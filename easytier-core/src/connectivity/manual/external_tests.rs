//! Manual connections over a host-owned external transport.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use anyhow::Result;
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use super::discovery::CoreManualEndpointResolver;
use super::*;
use crate::{
    connectivity::composite::{ConnectorEnvironment, ConnectorHostAdapter, ConnectorRuntime},
    connectivity::protocol::{CoreClientProtocolConfig, CoreClientProtocolUpgrader},
    host::testkit::{TestDns, TestHost, TestTcpSocket, TestUdpSocket},
    packet::ZCPacket,
    proto::peer_rpc::GetIpListResponse,
    socket::{
        SocketContext,
        tcp::{TcpConnectOptions, VirtualTcpSocketFactory},
        udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocketFactory},
    },
    tunnel::ring::create_ring_tunnel_pair as pair,
};

/// Connects scheme `memext` by handing out one prepared tunnel.
struct ExternalHost {
    sockets: TestHost,
    supports_memext: bool,
    tunnel: Mutex<Option<Box<dyn Tunnel>>>,
    dialed: Mutex<Vec<String>>,
}

impl ExternalHost {
    fn new(supports_memext: bool, tunnel: Box<dyn Tunnel>) -> Self {
        Self {
            sockets: TestHost::default(),
            supports_memext,
            tunnel: Mutex::new(Some(tunnel)),
            dialed: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for ExternalHost {
    type Socket = TestTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        let head = match options.remote_addr.port() {
            81 => "302 Found\r\nLocation: https://memext://PeerAbC\r\n\r\n",
            82 => "200 OK\r\n\r\nmemext://PeerAbC\n",
            83 => "302 Found\r\nLocation: https://unclaimed://PeerAbC\r\n\r\n",
            _ => return self.sockets.connect_tcp(options).await,
        };
        let (client, mut server) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let _ = server.read(&mut [0; 512]).await;
            let msg = format!("HTTP/1.1 {head}");
            let _ = server.write_all(msg.as_bytes()).await;
        });
        Ok(TestTcpSocket(client))
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for ExternalHost {
    type Socket = TestUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        self.sockets.bind_udp(options).await
    }
}

#[async_trait]
impl ManualConnectorHost for ExternalHost {
    fn supports_external_tunnel(&self, scheme: &str) -> bool {
        self.supports_memext && scheme == "memext"
    }

    async fn connect_external_tunnel(&self, url: &Url) -> anyhow::Result<Option<Box<dyn Tunnel>>> {
        if !self.supports_external_tunnel(url.scheme()) {
            return Ok(None);
        }
        self.dialed.lock().unwrap().push(url.as_str().to_owned());
        Ok(self.tunnel.lock().unwrap().take())
    }

    async fn local_addr_for_remote(
        &self,
        _remote_addr: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        anyhow::bail!("external connections must not probe routes")
    }

    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
        anyhow::bail!("external connections must not collect interfaces")
    }
}

#[derive(Default)]
struct MemExtTxtResolver(Duration);

#[async_trait]
impl ManualEndpointResolver for MemExtTxtResolver {
    async fn resolve_endpoint(&self, url: &Url) -> Result<Url> {
        tokio::time::sleep(self.0).await;
        if url.scheme() == "http" {
            let h = Arc::new(ExternalHost::new(false, pair().0));
            let d = Arc::new(TestDns);
            let r = CoreManualEndpointResolver::new(h, d.clone(), d, Default::default());
            return r.resolve_endpoint(url).await;
        }
        let s = if url.path() == "/slow" {
            "memext://slow"
        } else {
            "memext://PeerAbC"
        };
        Ok(s.parse().unwrap())
    }
}

fn connector(host: ExternalHost) -> ManualTunnelConnector<ExternalHost> {
    ManualTunnelConnector::new(
        Arc::new(host),
        Arc::new(TestDns),
        Arc::new(MemExtTxtResolver::default()),
        Arc::new(CoreClientProtocolUpgrader::<TestTcpSocket>::new(
            CoreClientProtocolConfig::default(),
        )),
        ManualConnectorOptions::default(),
    )
}

async fn assert_carries_packets(client: Box<dyn Tunnel>, server: Box<dyn Tunnel>) {
    let (_client_stream, mut client_sink) = client.split();
    let (mut server_stream, _server_sink) = server.split();
    client_sink
        .send(ZCPacket::new_with_payload(b"external"))
        .await
        .unwrap();
    assert_eq!(
        server_stream.next().await.unwrap().unwrap().payload(),
        b"external"
    );
}

#[tokio::test]
async fn connect_dials_a_host_supported_external_scheme() {
    let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
    let connector = connector(ExternalHost::new(true, client));

    let tunnel = connector
        .connect("memext://PeerAbC".parse().unwrap(), IpVersion::Both)
        .await
        .unwrap();
    assert_eq!(*connector.host.dialed.lock().unwrap(), ["memext://PeerAbC"]);

    assert_carries_packets(tunnel, server).await;
    for u in ["http://127.0.0.1:81/", "http://127.0.0.1:82/"] {
        let (c, s) = pair();
        let conn = self::connector(ExternalHost::new(true, c));
        let url = u.parse().unwrap();
        let tun = conn.connect(url, IpVersion::Both).await.unwrap();
        let i = tun.info().unwrap();
        assert_eq!(*conn.host.dialed.lock().unwrap(), ["memext://PeerAbC"]);
        assert_eq!(i.tunnel_type, "http-");
        assert_eq!(i.remote_addr.unwrap().url, u);
        assert_carries_packets(tun, s).await;
    }
}

#[tokio::test]
async fn discovery_may_resolve_to_a_host_supported_external_scheme() {
    let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
    let connector = connector(ExternalHost::new(true, client));

    let tunnel = connector
        .connect("txt://bootstrap.example".parse().unwrap(), IpVersion::Both)
        .await
        .unwrap();

    // Discovery prefixes the inner tunnel type (empty for this ring pair) and
    // records the URL that was asked for.
    let info = tunnel.info().unwrap();
    assert_eq!(*connector.host.dialed.lock().unwrap(), ["memext://PeerAbC"]);
    assert_eq!(info.tunnel_type, "txt-");
    assert_eq!(
        info.remote_addr.unwrap().to_string(),
        "txt://bootstrap.example"
    );
    assert_carries_packets(tunnel, server).await;
}

#[tokio::test]
async fn connect_rejects_an_external_scheme_the_host_does_not_support() {
    let (client, _server) = crate::tunnel::ring::create_ring_tunnel_pair();
    let connector = connector(ExternalHost::new(false, client));

    let error = match connector
        .connect("memext://peer".parse().unwrap(), IpVersion::Both)
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("memext must be refused when the host does not support it"),
    };
    assert!(error.to_string().contains("unsupported"), "{error}");
    let u = "http://127.0.0.1:83/".parse().unwrap();
    let e = connector.connect(u, IpVersion::Both).await.err().unwrap();
    assert!(e.to_string().contains("unsupported"), "{e}");
}

#[tokio::test]
async fn built_in_schemes_take_precedence_over_external_claims() {
    #[derive(Default)]
    struct GreedyHost(Mutex<Vec<String>>, Mutex<Vec<String>>);

    #[async_trait]
    impl VirtualTcpSocketFactory for GreedyHost {
        type Socket = TestTcpSocket;
        async fn connect_tcp(&self, _: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            anyhow::bail!("unused")
        }
    }

    #[async_trait]
    impl VirtualUdpSocketFactory for GreedyHost {
        type Socket = TestUdpSocket;
        async fn bind_udp(&self, _: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            anyhow::bail!("unused")
        }
    }

    type Ctx = SocketContext;
    type V6Src = Option<PreferredIpv6Source>;
    #[async_trait]
    impl ConnectorRuntime for GreedyHost {
        fn supports_external_tunnel(&self, s: &str) -> bool {
            matches!(s, "ws" | "wss")
        }
        async fn connect_external_tunnel(&self, u: &Url) -> Result<Option<Box<dyn Tunnel>>> {
            self.0.lock().unwrap().push(u.as_str().to_owned());
            Ok(Some(pair().0))
        }
        async fn connect_byte_stream(&self, _: &Url) -> Result<ConnectedByteStream<TestTcpSocket>> {
            anyhow::bail!("unused")
        }
        async fn local_addr_for_remote(&self, _: SocketAddr, _: Ctx) -> Result<SocketAddr> {
            anyhow::bail!("unused")
        }
        async fn collect_ip_addrs(&self, _: &Ctx) -> GetIpListResponse {
            Default::default()
        }
        async fn preferred_ipv6_source(&self, _: Ipv6Addr, _: Ctx) -> V6Src {
            None
        }
    }
    impl ConnectorEnvironment for GreedyHost {
        fn socket_context(&self) -> SocketContext {
            Default::default()
        }
        fn mapped_listeners(&self) -> Vec<Url> {
            Vec::new()
        }
        fn is_local_ip(&self, _: &IpAddr) -> bool {
            false
        }
    }
    #[async_trait]
    impl ExternalTunnelConnector for GreedyHost {
        fn supports_scheme(&self, _: &str) -> bool {
            true
        }
        fn connect_timeout(&self, _: &str) -> Option<Duration> {
            Some(Duration::from_millis(60))
        }
        async fn connect(&self, u: &Url) -> Result<Box<dyn Tunnel>> {
            self.1.lock().unwrap().push(u.as_str().to_owned());
            if u.host_str() == Some("slow") {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Ok(pair().0)
        }
    }

    let rt = Arc::new(GreedyHost::default());
    let adapter = ConnectorHostAdapter::new(rt.clone(), rt.clone());
    let host = Arc::new(adapter.with_external_tunnel_connector(rt.clone()));
    let (ms, sec5) = (Duration::from_millis, Duration::from_secs(5));
    for s in ["tcp", "udp", "txt", "http", "ws", "wss", "memext"] {
        let ok = matches!(s, "ws" | "wss" | "memext");
        let to = (s == "memext").then_some(ms(60));
        assert_eq!(host.supports_external_tunnel(s), ok);
        assert_eq!(host.external_connect_timeout(s), to);
    }
    let up = Arc::new(CoreClientProtocolUpgrader::new(Default::default()));
    let mk = |d, t| {
        let mut options = ManualConnectorOptions::default();
        options.endpoint_discovery_timeout = t;
        Arc::new(ManualConnectorData {
            state: Default::default(),
            peer_manager: Weak::new(),
            host: host.clone(),
            dns: Arc::new(TestDns),
            endpoint_resolver: Arc::new(MemExtTxtResolver(d)),
            protocol: up.clone(),
            ring_registry: Default::default(),
            events: Arc::new(()),
            options,
        })
    };
    let (data, d0) = (mk(Duration::ZERO, sec5), Arc::new(TestDns));
    let r0 = data.endpoint_resolver.clone();
    let m = ManualTunnelConnector::new(host.clone(), d0, r0, up.clone(), Default::default());
    for u in ["ws://relay.example/", "wss://relay.example/"] {
        let url: Url = u.parse().unwrap();
        m.connect(url.clone(), IpVersion::Both).await.unwrap();
        let err = reconnect(data.clone(), url).await.unwrap_err().to_string();
        assert!(err.contains("peer manager is gone"), "{u}: {err}");
    }
    assert_eq!(rt.0.lock().unwrap().len(), 4);
    assert!(rt.1.lock().unwrap().is_empty());

    let slow: Url = "txt://b.test/slow".parse().unwrap();
    let e1 = reconnect(mk(ms(20), sec5), slow.clone()).await.unwrap_err();
    let e2 = reconnect(mk(ms(250), ms(40)), slow).await.unwrap_err();
    assert!(e1.to_string().contains("connect timeout"), "{e1}");
    assert!(e2.to_string().contains("discover timeout"), "{e2}");
}
