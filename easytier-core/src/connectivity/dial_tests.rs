use super::*;
use crate::host::testkit::{TestHost, TestTcpSocket, TestUdpSocket};
use crate::socket::{tcp::TcpConnectOptions, udp::UdpBindOptions};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy)]
enum Behavior {
    Error,
    Pending,
    Success,
}
struct Host(Behavior);
#[async_trait::async_trait]
impl VirtualTcpSocketFactory for Host {
    type Socket = TestTcpSocket;
    async fn connect_tcp(&self, _: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        match self.0 {
            Behavior::Error => anyhow::bail!("transport failed"),
            Behavior::Pending => std::future::pending().await,
            Behavior::Success => Ok(TestTcpSocket(tokio::io::duplex(64).0)),
        }
    }
}
#[async_trait::async_trait]
impl VirtualUdpSocketFactory for Host {
    type Socket = TestUdpSocket;
    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        TestHost::default().bind_udp(options).await
    }
}
struct Protocol {
    behavior: Behavior,
    calls: AtomicUsize,
}
#[async_trait::async_trait]
impl ClientProtocolUpgrader<TestTcpSocket> for Protocol {
    fn supports_scheme(&self, _: &str) -> bool {
        true
    }
    async fn upgrade_client(
        &self,
        _: ConnectedTransport<TestTcpSocket>,
        _: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.behavior {
            Behavior::Error => anyhow::bail!("protocol failed"),
            Behavior::Pending => std::future::pending().await,
            Behavior::Success => Ok(crate::tunnel::ring::create_ring_tunnel_pair().0),
        }
    }
}

#[tokio::test]
async fn gateway_transport_error_remains_retryable_without_interface_binding() {
    let protocol = Protocol {
        behavior: Behavior::Success,
        calls: AtomicUsize::new(0),
    };
    let mut dial = ClientDial::new(Arc::new(Host(Behavior::Error)), &protocol);
    let result = dial
        .connect(
            IpTransport::Tcp(TcpSocketPurpose::DirectConnect, &TcpBindOptions::default()),
            "192.168.20.3:11010".parse().unwrap(),
            vec![],
            "tcp://192.168.20.3:11010".parse().unwrap(),
        )
        .await;
    assert!(result.is_err());
    assert!(
        dial.transport_connect_pending,
        "transport failure must permit gateway recovery"
    );
    assert_eq!(protocol.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn gateway_transport_timeout_is_distinct_from_protocol_timeout() {
    for (transport, upgrade, retryable) in [
        (Behavior::Pending, Behavior::Success, true),
        (Behavior::Success, Behavior::Pending, false),
        (Behavior::Success, Behavior::Error, false),
    ] {
        let protocol = Protocol {
            behavior: upgrade,
            calls: AtomicUsize::new(0),
        };
        let mut dial = ClientDial::new(Arc::new(Host(transport)), &protocol);
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            dial.connect(
                IpTransport::Tcp(TcpSocketPurpose::DirectConnect, &TcpBindOptions::default()),
                "192.168.20.3:11010".parse().unwrap(),
                vec![],
                "tcp://192.168.20.3:11010".parse().unwrap(),
            ),
        )
        .await;
        assert!(!matches!(result, Ok(Ok(_))));
        assert_eq!(
            dial.transport_connect_pending, retryable,
            "protocol work must never trigger route recovery"
        );
    }
}
