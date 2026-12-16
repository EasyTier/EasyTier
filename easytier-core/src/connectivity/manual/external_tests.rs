//! Manual connections over a host-owned external transport.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use url::Url;

use super::*;
use crate::{
    connectivity::protocol::{CoreClientProtocolConfig, CoreClientProtocolUpgrader},
    host::testkit::{TestDns, TestHost, TestTcpSocket, TestUdpSocket},
    packet::ZCPacket,
    socket::{
        SocketContext,
        tcp::{TcpConnectOptions, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, VirtualUdpSocketFactory},
    },
};

/// Connects scheme `memext` by handing out one prepared tunnel.
struct ExternalHost {
    sockets: TestHost,
    supports_memext: bool,
    tunnel: Mutex<Option<Box<dyn Tunnel>>>,
}

impl ExternalHost {
    fn new(supports_memext: bool, tunnel: Box<dyn Tunnel>) -> Self {
        Self {
            sockets: TestHost::default(),
            supports_memext,
            tunnel: Mutex::new(Some(tunnel)),
        }
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for ExternalHost {
    type Socket = TestTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        self.sockets.connect_tcp(options).await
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

/// Resolves every discovery URL to `memext://peer`.
struct MemExtTxtResolver;

#[async_trait]
impl ManualEndpointResolver for MemExtTxtResolver {
    async fn resolve_endpoint(&self, _url: &Url) -> anyhow::Result<Url> {
        Ok("memext://peer".parse().unwrap())
    }
}

fn connector(host: ExternalHost) -> ManualTunnelConnector<ExternalHost> {
    ManualTunnelConnector::new(
        Arc::new(host),
        Arc::new(TestDns),
        Arc::new(MemExtTxtResolver),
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
        .connect("memext://peer".parse().unwrap(), IpVersion::Both)
        .await
        .unwrap();

    assert_carries_packets(tunnel, server).await;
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
}

#[test]
fn built_in_schemes_take_precedence_over_external_claims() {
    struct GreedyHost;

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

    #[async_trait]
    impl ManualConnectorHost for GreedyHost {
        fn supports_external_tunnel(&self, _scheme: &str) -> bool {
            true
        }
        fn external_connect_timeout(&self, scheme: &str) -> Option<Duration> {
            (scheme == "memext").then_some(Duration::from_secs(15))
        }
        async fn local_addr_for_remote(
            &self,
            _: SocketAddr,
            _: SocketContext,
        ) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("unused")
        }
        async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
            anyhow::bail!("unused")
        }
    }

    let host = GreedyHost;
    assert!(!is_external_connector_scheme(&host, "tcp"));
    assert!(!is_external_connector_scheme(&host, "udp"));
    assert!(!is_external_connector_scheme(&host, "txt"));
    assert!(!is_external_connector_scheme(&host, "http"));
    assert!(is_external_connector_scheme(&host, "memext"));
    assert_eq!(
        host.external_connect_timeout("memext"),
        Some(Duration::from_secs(15))
    );
}
