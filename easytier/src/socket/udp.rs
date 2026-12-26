use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

use async_trait::async_trait;
#[cfg(any(feature = "wireguard", test))]
use easytier_core::socket::{
    NetNamespace,
    udp::{UdpSessionAcceptKind, UdpSessionListenRequest, UdpSessionSocketListener},
};
use easytier_core::socket::{
    SocketContext,
    udp::{
        MAX_UDP_DATAGRAM_SIZE, MAX_UDP_SESSION_DATAGRAM_SIZE, UdpBindOptions, UdpSocketDatagram,
        UdpSocketPurpose, UdpSocketRecvMeta, UdpSocketSendMeta, VirtualUdpSocket,
        VirtualUdpSocketFactory,
    },
};
use tokio::net::UdpSocket;

#[cfg(any(feature = "wireguard", test))]
use crate::host_runtime::{NativeHostRuntime, native_host_runtime};
use crate::{
    common::netns::NetNS,
    tunnel::common::{BindDev, bind},
};

use super::udp_src;

pub(crate) const UDP_DEVICE_BINDING_SUPPORTED: bool = cfg!(any(
    target_os = "windows",
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "fuchsia",
    target_env = "ohos"
));

#[cfg(any(feature = "wireguard", test))]
pub(crate) type RuntimeUdpSessionSocketListener = UdpSessionSocketListener<NativeHostRuntime>;

#[cfg(any(feature = "wireguard", test))]
pub(crate) fn new_runtime_udp_session_listener(
    url: url::Url,
    mut request: UdpSessionListenRequest,
    accept_kind: UdpSessionAcceptKind,
    net_ns: NetNS,
) -> RuntimeUdpSessionSocketListener {
    request.bind.context.netns = net_ns.name().map(NetNamespace::new);
    let runtime = native_host_runtime();
    UdpSessionSocketListener::new_with_request(url, request, accept_kind, runtime)
}

pub struct RuntimeUdpSocket {
    socket: Arc<UdpSocket>,
    context: SocketContext,
    #[cfg(unix)]
    receive_buffer: parking_lot::Mutex<bytes::BytesMut>,
}

impl RuntimeUdpSocket {
    #[cfg(test)]
    fn new(socket: Arc<UdpSocket>) -> Self {
        Self::new_with_context(socket, SocketContext::default())
    }

    pub(crate) fn new_with_context(socket: Arc<UdpSocket>, context: SocketContext) -> Self {
        if let Err(err) = udp_src::enable_recv_pktinfo(&socket) {
            tracing::debug!(?err, "enable udp pktinfo failed");
        }
        Self {
            socket,
            context,
            #[cfg(unix)]
            receive_buffer: Default::default(),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }
}

#[async_trait]
impl VirtualUdpSocket for RuntimeUdpSocket {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn socket_context(&self) -> SocketContext {
        self.context.clone()
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(data, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await
    }

    async fn send_to_with_meta(
        &self,
        data: &[u8],
        addr: SocketAddr,
        meta: UdpSocketSendMeta,
    ) -> std::io::Result<usize> {
        if let (Some(IpAddr::V6(src)), Some(ifindex), SocketAddr::V6(dst)) =
            (meta.src_ip, meta.src_ifindex, addr)
        {
            return udp_src::send_to_with_src_ipv6(&self.socket, src, ifindex, dst, data);
        }
        if let Some(src_ip) = meta.src_ip {
            // OHOS reports IPv6 destinations but cannot select an IPv6 source.
            #[cfg(target_env = "ohos")]
            if src_ip.is_ipv6() {
                return self.socket.send_to(data, addr).await;
            }
            return udp_src::send_to_with_src_ip(&self.socket, src_ip, addr, data).await;
        }
        self.socket.send_to(data, addr).await
    }

    async fn recv_from_with_meta(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, UdpSocketRecvMeta)> {
        let (len, addr, dst_ip) = udp_src::recv_from_with_dst_ip(&self.socket, buf).await?;
        Ok((len, addr, UdpSocketRecvMeta { dst_ip }))
    }

    #[cfg(unix)]
    async fn recv_datagram(&self) -> std::io::Result<UdpSocketDatagram> {
        let (payload, remote_addr, dst_ip) = udp_src::recv_datagram_with_dst_ip(
            &self.socket,
            &self.receive_buffer,
            MAX_UDP_DATAGRAM_SIZE,
        )
        .await?;
        Ok(UdpSocketDatagram {
            payload,
            remote_addr,
            meta: UdpSocketRecvMeta { dst_ip },
        })
    }

    #[cfg(unix)]
    async fn recv_session_datagram(&self) -> std::io::Result<UdpSocketDatagram> {
        let (payload, remote_addr, dst_ip) = udp_src::recv_datagram_with_dst_ip(
            &self.socket,
            &self.receive_buffer,
            MAX_UDP_SESSION_DATAGRAM_SIZE,
        )
        .await?;
        Ok(UdpSocketDatagram {
            payload,
            remote_addr,
            meta: UdpSocketRecvMeta { dst_ip },
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RuntimeUdpSocketFactory;

impl RuntimeUdpSocketFactory {
    pub(crate) fn new() -> Self {
        Self
    }

    fn bind_device_for(&self, options: &UdpBindOptions) -> BindDev {
        if let Some(bind_device) = &options.bind_device {
            return BindDev::from(bind_device.as_str());
        }

        if options.need_protect
            && !options
                .local_addr
                .is_some_and(|addr| addr.ip().is_loopback())
            && matches!(
                options.purpose,
                UdpSocketPurpose::StunProbe
                    | UdpSocketPurpose::HolePunchControl
                    | UdpSocketPurpose::HolePunchCandidate
            )
            && let Some(device) = &options.context.udp_bind_device
        {
            return BindDev::from(device.as_str());
        }

        if matches!(
            options.purpose,
            UdpSocketPurpose::DirectConnect
                | UdpSocketPurpose::PortBoundListener
                | UdpSocketPurpose::PortForward
        ) {
            return BindDev::Auto;
        }

        BindDev::Disabled
    }
}

/// Creates a host-owned UDP socket, including any required protection, before
/// it can be used by DNS, a route probe, or a virtual socket adapter.
pub(crate) async fn create_udp_socket(options: &UdpBindOptions) -> anyhow::Result<UdpSocket> {
    anyhow::ensure!(
        options.context.udp_bind_device.is_none() || UDP_DEVICE_BINDING_SUPPORTED,
        "UDP device binding is unsupported by this platform"
    );
    let factory = RuntimeUdpSocketFactory::new();
    let bind_addr = options
        .local_addr
        .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
    Ok(bind::<UdpSocket>()
        .addr(bind_addr)
        .dev(factory.bind_device_for(options))
        .net_ns(NetNS::from_socket_context(&options.context))
        .only_v6(options.only_v6)
        // Independent UDP receivers must not share a bound endpoint, including
        // kernel-assigned ports. Only an explicit request may enable reuse.
        .reuse_addr(options.reuse_addr)
        .reuse_port(options.reuse_port)
        .maybe_socket_mark(options.context.socket_mark)
        .need_protect(options.need_protect)
        .call()
        .await?)
}

#[async_trait]
impl VirtualUdpSocketFactory for RuntimeUdpSocketFactory {
    type Socket = RuntimeUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let socket = create_udp_socket(&options).await?;
        Ok(Arc::new(RuntimeUdpSocket::new_with_context(
            Arc::new(socket),
            options.context,
        )))
    }
}

#[cfg(test)]
mod tests {
    use easytier_core::{
        socket::SocketListener,
        socket::udp::{
            UdpSessionListenRequest, send_v4_hole_punch_control_packet,
            send_v6_hole_punch_control_packet,
        },
    };

    use crate::host_runtime::native_host_runtime;

    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runtime_udp_bind_rejects_occupied_port() {
        for local_addr in ["0.0.0.0:0", "[::]:0"] {
            let local_addr = local_addr.parse().unwrap();
            for bind in [
                UdpBindOptions::port_bound_listener(local_addr),
                UdpBindOptions::proxy_nat().with_local_addr(Some(local_addr)),
                UdpBindOptions::port_forward(local_addr),
            ] {
                let bind = bind.with_only_v6(true);
                let listener = create_udp_socket(&bind).await.unwrap();
                let occupied = bind.with_local_addr(Some(listener.local_addr().unwrap()));

                for reuse_addr in [false, true] {
                    let error = create_udp_socket(&occupied.clone().with_reuse_addr(reuse_addr))
                        .await
                        .expect_err("another socket must not share a bound receive endpoint");
                    assert!(matches!(
                        error.downcast_ref::<easytier_core::tunnel::TunnelError>(),
                        Some(easytier_core::tunnel::TunnelError::IOError(error))
                            if error.kind() == std::io::ErrorKind::AddrInUse
                    ));
                }

                drop(listener);
                create_udp_socket(&occupied).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn runtime_udp_listeners_keep_ephemeral_ports_and_packets_separate() {
        for (bind_addr, loopback) in [
            ("0.0.0.0:0", "127.0.0.1".parse::<IpAddr>().unwrap()),
            ("[::]:0", "::1".parse::<IpAddr>().unwrap()),
        ] {
            let bind_addr = bind_addr.parse().unwrap();
            let binds = [
                UdpBindOptions::port_bound_listener(bind_addr),
                UdpBindOptions::proxy_nat().with_local_addr(Some(bind_addr)),
                UdpBindOptions::port_forward(bind_addr),
            ];
            let mut listeners = Vec::new();
            let mut ports = std::collections::HashSet::new();
            for index in 0..128 {
                let bind = binds[index % binds.len()].clone().with_only_v6(true);
                let listener = create_udp_socket(&bind).await.unwrap();
                assert!(ports.insert(listener.local_addr().unwrap().port()));
                listeners.push(listener);
            }

            let sender = UdpSocket::bind(SocketAddr::new(loopback, 0)).await.unwrap();
            for (index, listener) in listeners.iter().enumerate() {
                let destination = SocketAddr::new(loopback, listener.local_addr().unwrap().port());
                sender.send_to(&[index as u8], destination).await.unwrap();
            }
            for (index, listener) in listeners.iter().enumerate() {
                let mut packet = [0; 16];
                let (len, source) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    listener.recv_from(&mut packet),
                )
                .await
                .expect("listener did not receive its packet")
                .unwrap();
                assert_eq!(&packet[..len], &[index as u8]);
                assert_eq!(source, sender.local_addr().unwrap());
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn runtime_udp_socket_reports_ipv4_destination_ip() {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                b"pktinfo",
                SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port())),
            )
            .await
            .unwrap();

        let mut buf = [0; 32];
        let (len, _peer, meta) = runtime_socket.recv_from_with_meta(&mut buf).await.unwrap();

        assert_eq!(&buf[..len], b"pktinfo");
        assert_eq!(meta.dst_ip, Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_udp_socket_receives_owned_datagram_with_destination_ip() {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                b"owned-pktinfo",
                SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port())),
            )
            .await
            .unwrap();

        let datagram = runtime_socket.recv_datagram().await.unwrap();

        assert_eq!(datagram.payload, b"owned-pktinfo".as_slice());
        assert_eq!(
            datagram.meta.dst_ip,
            Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_udp_socket_drops_truncated_datagrams() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();

        // Keep a prefix alive across the truncated read and a refill.
        client.send_to(b"first", server_addr).await.unwrap();
        let first = runtime_socket.recv_session_datagram().await.unwrap();
        client
            .send_to(&vec![0xAA; MAX_UDP_SESSION_DATAGRAM_SIZE + 1], server_addr)
            .await
            .unwrap();
        client
            .send_to(b"after-oversized", server_addr)
            .await
            .unwrap();

        let datagram = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            runtime_socket.recv_session_datagram(),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(datagram.payload, b"after-oversized".as_slice());
        let full = vec![0x55; MAX_UDP_SESSION_DATAGRAM_SIZE];
        for _ in 0..2 {
            client.send_to(&full, server_addr).await.unwrap();
            let received = runtime_socket.recv_session_datagram().await.unwrap();
            assert_eq!(received.payload, full);
        }
        assert_eq!(first.payload, b"first".as_slice());
        assert_eq!(datagram.payload, b"after-oversized".as_slice());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn runtime_udp_socket_pins_configured_source_address() {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = socket.local_addr().unwrap().port();
        let target = SocketAddr::from(([127, 0, 0, 2], server_port));

        client.send_to(b"ping", target).await.unwrap();
        let datagram = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            runtime_socket.recv_datagram(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(datagram.payload, b"ping".as_slice());
        assert_eq!(
            datagram.meta.dst_ip,
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)))
        );

        runtime_socket
            .send_to_with_meta(
                b"pong",
                datagram.remote_addr,
                UdpSocketSendMeta {
                    src_ip: datagram.meta.dst_ip,
                    src_ifindex: None,
                },
            )
            .await
            .unwrap();
        let mut buf = [0; 16];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..len], b"pong");
        assert_eq!(source, SocketAddr::from(([127, 0, 0, 2], server_port)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn runtime_udp_socket_dual_stack_pins_ipv4_source_address() {
        let socket = Arc::new(UdpSocket::bind("[::]:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = socket.local_addr().unwrap().port();
        let target = SocketAddr::from(([127, 0, 0, 2], server_port));

        client.send_to(b"ping", target).await.unwrap();
        let datagram = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            runtime_socket.recv_datagram(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(datagram.payload, b"ping".as_slice());
        assert_eq!(
            datagram.meta.dst_ip,
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)))
        );

        runtime_socket
            .send_to_with_meta(
                b"pong",
                datagram.remote_addr,
                UdpSocketSendMeta {
                    src_ip: datagram.meta.dst_ip,
                    src_ifindex: None,
                },
            )
            .await
            .unwrap();
        let mut buf = [0; 16];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..len], b"pong");
        assert_eq!(source, SocketAddr::from(([127, 0, 0, 2], server_port)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn runtime_udp_socket_pins_ipv6_source_address() {
        use std::net::Ipv6Addr;

        let socket = Arc::new(UdpSocket::bind("[::]:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let server_port = socket.local_addr().unwrap().port();
        let target = SocketAddr::from((Ipv6Addr::LOCALHOST, server_port));

        client.send_to(b"ping", target).await.unwrap();
        let datagram = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            runtime_socket.recv_datagram(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(datagram.payload, b"ping".as_slice());
        assert_eq!(datagram.meta.dst_ip, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        runtime_socket
            .send_to_with_meta(
                b"pong",
                datagram.remote_addr,
                UdpSocketSendMeta {
                    src_ip: datagram.meta.dst_ip,
                    src_ifindex: None,
                },
            )
            .await
            .unwrap();
        let mut buf = [0; 16];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..len], b"pong");
        assert_eq!(source, target);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn runtime_udp_socket_default_meta_uses_normal_send() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sender_addr = sender.local_addr().unwrap();
        let runtime_socket = RuntimeUdpSocket::new(sender);

        runtime_socket
            .send_to_with_meta(
                b"plain",
                server.local_addr().unwrap(),
                UdpSocketSendMeta::default(),
            )
            .await
            .unwrap();
        let mut buf = [0; 16];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            server.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..len], b"plain");
        assert_eq!(source, sender_addr);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runtime_udp_session_replies_from_received_destination_address() {
        use easytier_core::socket::udp::{UdpSessionSocket, new_syn_packet};

        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let mut listener = new_runtime_udp_session_listener(
            "udp://0.0.0.0:0".parse().unwrap(),
            UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(local_addr)),
            UdpSessionAcceptKind::EasyTierMux,
            NetNS::new(None),
        );
        listener.listen().await.unwrap();
        let port = listener.local_url().port().unwrap();
        let listener = Arc::new(listener);
        let accept = tokio::spawn({
            let listener = listener.clone();
            async move { listener.accept_session().await }
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocketAddr::from(([127, 0, 0, 2], port));
        let syn = new_syn_packet(0x1122_3344, 0x0102_0304_0506_0708).into_bytes();
        client.send_to(&syn, target).await.unwrap();

        let mut sack = [0; 256];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut sack),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(len > 0);
        assert_eq!(
            source, target,
            "SACK must leave from the destination address of the SYN"
        );

        let session = tokio::time::timeout(std::time::Duration::from_secs(2), accept)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        session.send(b"payload").await.unwrap();
        let mut data = [0; 256];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(len > 0);
        assert_eq!(
            source, target,
            "session data must leave from the same destination address"
        );
    }

    #[tokio::test]
    async fn runtime_v4_hole_punch_control_packet_is_forwarded() {
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let mut listener = new_runtime_udp_session_listener(
            "udp://0.0.0.0:0".parse().unwrap(),
            UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(local_addr)),
            UdpSessionAcceptKind::EasyTierMux,
            NetNS::new(None),
        );
        listener.listen().await.unwrap();

        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = native_host_runtime();
        send_v4_hole_punch_control_packet(
            runtime.as_ref(),
            SocketContext::default(),
            listener.local_url().port().unwrap(),
            match receiver.local_addr().unwrap() {
                SocketAddr::V4(addr) => addr,
                SocketAddr::V6(_) => unreachable!(),
            },
        )
        .await
        .unwrap();

        let mut buf = [0; 128];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("timeout waiting for v4 hole-punch packet")
        .unwrap();
    }

    #[tokio::test]
    async fn runtime_v6_hole_punch_control_packet_is_forwarded() {
        let local_addr = "[::]:0".parse().unwrap();
        let mut listener = new_runtime_udp_session_listener(
            "udp://[::]:0".parse().unwrap(),
            UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(local_addr)),
            UdpSessionAcceptKind::EasyTierMux,
            NetNS::new(None),
        );
        listener.listen().await.unwrap();

        let receiver = UdpSocket::bind("[::1]:0").await.unwrap();
        let runtime = native_host_runtime();
        send_v6_hole_punch_control_packet(
            runtime.as_ref(),
            SocketContext::default(),
            listener.local_url().port().unwrap(),
            match receiver.local_addr().unwrap() {
                SocketAddr::V6(addr) => addr,
                SocketAddr::V4(_) => unreachable!(),
            },
            None,
        )
        .await
        .unwrap();

        let mut buf = [0; 128];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("timeout waiting for v6 hole-punch packet")
        .unwrap();
    }

    #[test]
    fn factory_interprets_bind_device_by_purpose() {
        let listener_addr = SocketAddr::from(([0, 0, 0, 0], 11010));
        let factory = RuntimeUdpSocketFactory::new();

        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::port_bound_listener(listener_addr)),
            BindDev::Auto
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::direct_connect()),
            BindDev::Auto
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::port_forward(listener_addr)),
            BindDev::Auto
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::port_lease(listener_addr)),
            BindDev::Disabled
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::hole_punch_control()),
            BindDev::Disabled
        ));
    }

    #[test]
    fn configured_discovery_and_punch_sockets_share_the_physical_device() {
        let factory = RuntimeUdpSocketFactory::new();
        for options in [
            UdpBindOptions::stun_probe(),
            UdpBindOptions::hole_punch_control(),
            UdpBindOptions::hole_punch_candidate(),
        ] {
            let options = options.with_context(
                SocketContext::default().with_udp_bind_device(Some("device0".to_owned())),
            );
            assert!(
                matches!(factory.bind_device_for(&options), BindDev::Custom(device) if device == "device0")
            );
        }
    }

    #[test]
    fn configured_underlay_device_keeps_local_and_proxy_sockets_separate() {
        let factory = RuntimeUdpSocketFactory::new();
        let context = SocketContext::default().with_udp_bind_device(Some("device0".to_owned()));
        for options in [
            UdpBindOptions::hole_punch_control().with_need_protect(false),
            UdpBindOptions::hole_punch_control()
                .with_local_addr(Some("127.0.0.1:0".parse().unwrap())),
            UdpBindOptions::proxy_nat(),
            UdpBindOptions::socks5(),
        ] {
            assert!(matches!(
                factory.bind_device_for(&options.with_context(context.clone())),
                BindDev::Disabled
            ));
        }
        assert!(
            matches!(factory.bind_device_for(&UdpBindOptions::stun_probe().with_context(context).with_bind_device(Some("loop0".to_owned()))), BindDev::Custom(device) if device == "loop0")
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn configured_udp_device_reaches_the_native_socket_option() {
        use std::os::fd::AsRawFd;
        for options in [
            UdpBindOptions::stun_probe(),
            UdpBindOptions::hole_punch_control(),
            UdpBindOptions::hole_punch_candidate(),
        ] {
            let socket = create_udp_socket(&options.with_context(
                SocketContext::default().with_udp_bind_device(Some("lo0".to_owned())),
            ))
            .await
            .unwrap();
            let mut index = 0_u32;
            let mut length = std::mem::size_of_val(&index) as nix::libc::socklen_t;
            let rc = unsafe {
                nix::libc::getsockopt(
                    socket.as_raw_fd(),
                    nix::libc::IPPROTO_IP,
                    nix::libc::IP_BOUND_IF,
                    (&mut index as *mut u32).cast(),
                    &mut length,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(index, unsafe { nix::libc::if_nametoindex(c"lo0".as_ptr()) });
            assert_ne!(index, 0);
        }
    }

    #[test]
    fn factory_applies_listener_bind_device_option() {
        let listener_addr = SocketAddr::from(([0, 0, 0, 0], 11010));
        let factory = RuntimeUdpSocketFactory::new();
        let options = UdpBindOptions::port_bound_listener(listener_addr)
            .with_bind_device(Some("eth0".to_owned()));

        match factory.bind_device_for(&options) {
            BindDev::Custom(dev) => assert_eq!(dev, "eth0"),
            bind_device => panic!("unexpected bind device: {bind_device:?}"),
        }
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::hole_punch_control()),
            BindDev::Disabled
        ));
    }
}
