use std::{net::SocketAddr, sync::Arc};

use anyhow::Context;
use cidr::IpCidr;
#[cfg(feature = "management")]
use easytier_core::management::ManagementServer;
use easytier_core::{management::ReadOnlyManagementServer, socket::SocketListener, tunnel::Tunnel};

#[cfg(feature = "management")]
use crate::{
    instance::config_storage::NativeConfigFileStorage, rpc_service::logger::NativeLoggerControl,
    web_client::DefaultHooks,
};
use crate::{
    instance::factory::NativeInstanceManager,
    proto::{
        rpc::standalone::{RuntimeRpcListener, runtime_rpc_listener},
        rpc_types::error::Error,
    },
};

#[cfg(feature = "management")]
pub struct ApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    rpc_server: ManagementServer<T>,
}

#[cfg(feature = "management")]
impl ApiRpcServer<RuntimeRpcListener> {
    pub fn new(
        rpc_portal: Option<String>,
        rpc_portal_whitelist: Option<Vec<IpCidr>>,
        instance_manager: Arc<NativeInstanceManager>,
    ) -> anyhow::Result<Self> {
        let rpc_addr = parse_rpc_portal(rpc_portal)?;
        let mut server = Self::from_tunnel(runtime_rpc_listener(rpc_addr), instance_manager);
        server.rpc_server.set_whitelist(rpc_portal_whitelist);

        Ok(server)
    }
}

#[cfg(feature = "management")]
impl<T> ApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub fn from_tunnel(tunnel: T, instance_manager: Arc<NativeInstanceManager>) -> Self {
        let rpc_server = ManagementServer::new(
            tunnel,
            instance_manager,
            Arc::new(DefaultHooks),
            Arc::new(NativeConfigFileStorage),
            Arc::new(NativeLoggerControl),
        );
        Self { rpc_server }
    }
}

#[cfg(feature = "management")]
impl<T> ApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub async fn serve(mut self) -> Result<Self, Error> {
        self.rpc_server.serve().await?;
        Ok(self)
    }

    pub fn with_rx_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.rpc_server.set_rx_timeout(timeout);
        self
    }
}

pub struct ReadOnlyApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    rpc_server: ReadOnlyManagementServer<T>,
}

impl ReadOnlyApiRpcServer<RuntimeRpcListener> {
    pub fn new(
        rpc_portal: Option<String>,
        rpc_portal_whitelist: Option<Vec<IpCidr>>,
        instance_manager: Arc<NativeInstanceManager>,
    ) -> anyhow::Result<Self> {
        let rpc_addr = parse_rpc_portal(rpc_portal)?;
        let mut server = Self::from_tunnel(runtime_rpc_listener(rpc_addr), instance_manager);
        server.rpc_server.set_whitelist(rpc_portal_whitelist);
        Ok(server)
    }
}

impl<T> ReadOnlyApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub fn from_tunnel(tunnel: T, instance_manager: Arc<NativeInstanceManager>) -> Self {
        Self {
            rpc_server: ReadOnlyManagementServer::new(tunnel, instance_manager),
        }
    }

    pub async fn serve(mut self) -> Result<Self, Error> {
        self.rpc_server.serve().await?;
        Ok(self)
    }

    pub fn with_rx_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.rpc_server.set_rx_timeout(timeout);
        self
    }
}

fn parse_rpc_portal(rpc_portal: Option<String>) -> anyhow::Result<SocketAddr> {
    let mut rpc_addr = if let Some(Ok(port)) = rpc_portal.as_ref().map(|s| s.parse::<u16>()) {
        Some(SocketAddr::from(([0, 0, 0, 0], port)))
    } else {
        rpc_portal
            .map(|addr| {
                addr.strip_prefix("tcp://")
                    .unwrap_or(&addr)
                    .parse::<SocketAddr>()
                    .context("failed to parse rpc portal address")
            })
            .transpose()?
    };
    select_proper_rpc_port(&mut rpc_addr)?;
    rpc_addr.ok_or_else(|| anyhow::anyhow!("failed to parse rpc portal address"))
}

fn select_proper_rpc_port(addr: &mut Option<SocketAddr>) -> anyhow::Result<()> {
    match addr {
        None => {
            *addr = Some(SocketAddr::from(([0, 0, 0, 0], 0)));
            select_proper_rpc_port(addr)?;
            Ok(())
        }
        Some(addr) => {
            if addr.port() == 0 {
                let Some(port) = crate::utils::find_free_tcp_port(15888..15900) else {
                    tracing::warn!(
                        "No free port found for RPC portal, skipping setting RPC portal"
                    );
                    return Err(anyhow::anyhow!("No free port found for RPC portal"));
                };
                addr.set_port(port);
            }
            Ok(())
        }
    }
}

#[cfg(all(test, feature = "management"))]
mod tests {
    use std::{fmt, sync::Arc, time::Duration};

    use easytier_core::{
        rpc::bidirect::BidirectRpcManager,
        socket::SocketListener,
        tunnel::{
            Tunnel,
            ring::{RingTunnel, create_ring_socket_pair, create_ring_tunnel_pair},
        },
    };
    use futures::StreamExt;
    use tokio::sync::mpsc;

    use crate::{
        instance::factory::native_instance_manager,
        proto::{
            api::logger::{GetLoggerConfigRequest, LoggerRpc, LoggerRpcClientFactory},
            common::TunnelInfo,
            rpc_types::controller::BaseController,
        },
    };

    use super::{ApiRpcServer, parse_rpc_portal};

    #[test]
    fn zero_rpc_portal_is_resolved_before_listener_binding() {
        assert_ne!(parse_rpc_portal(Some("0".to_owned())).unwrap().port(), 0);
    }

    #[test]
    fn rpc_portal_accepts_tcp_url() {
        assert_eq!(
            parse_rpc_portal(Some("tcp://127.0.0.1:15999".to_owned())).unwrap(),
            "127.0.0.1:15999".parse().unwrap()
        );
    }

    struct TestListener {
        url: url::Url,
        accepted: mpsc::Receiver<Box<dyn Tunnel>>,
    }

    impl fmt::Debug for TestListener {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.debug_struct("TestListener").finish()
        }
    }

    #[async_trait::async_trait]
    impl SocketListener for TestListener {
        type Accepted = Box<dyn Tunnel>;

        async fn listen(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            self.accepted
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("ring test listener closed"))
        }

        fn local_url(&self) -> url::Url {
            self.url.clone()
        }
    }

    #[tokio::test]
    async fn trusted_ring_management_transport_does_not_require_an_ip_host() {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (accepted, receiver) = mpsc::channel(1);
        accepted.send(server_tunnel).await.unwrap();
        let server = ApiRpcServer::from_tunnel(
            TestListener {
                url: "ring://management-test".parse().unwrap(),
                accepted: receiver,
            },
            Arc::new(native_instance_manager()),
        )
        .with_rx_timeout(Some(Duration::from_secs(1)))
        .serve()
        .await
        .unwrap();
        check_logger_rpc(client_tunnel).await;
        drop(server);
    }

    #[tokio::test]
    async fn tcp_management_uses_default_client_ranges() {
        let (accepted, receiver) = mpsc::channel(1);
        let server = ApiRpcServer::from_tunnel(
            TestListener {
                url: "tcp://0.0.0.0:15999".parse().unwrap(),
                accepted: receiver,
            },
            Arc::new(native_instance_manager()),
        )
        .serve()
        .await
        .unwrap();

        for (host, allowed) in [("192.0.2.1", false), ("127.0.0.1", true), ("[::1]", true)] {
            let (client, peer) = create_ring_socket_pair(16);
            let remote: url::Url = format!("tcp://{host}:12345").parse().unwrap();
            let info = TunnelInfo {
                tunnel_type: "tcp".into(),
                remote_addr: Some(remote.into()),
                ..Default::default()
            };
            accepted
                .send(Box::new(RingTunnel::new(peer, Some(info))))
                .await
                .unwrap();
            let client = Box::new(RingTunnel::new(client, None));
            if allowed {
                check_logger_rpc(client).await;
            } else {
                let (mut stream, _sink) = client.split();
                let packet = tokio::time::timeout(Duration::from_secs(1), stream.next())
                    .await
                    .unwrap();
                assert!(packet.is_none());
            }
        }
        drop(server);
    }

    async fn check_logger_rpc(client_tunnel: Box<dyn Tunnel>) {
        let client = BidirectRpcManager::new().set_rx_timeout(Some(Duration::from_secs(1)));
        client.run_with_tunnel(client_tunnel);
        call_logger_rpc(&client).await;
    }

    async fn call_logger_rpc(client: &BidirectRpcManager) {
        let logger = client
            .rpc_client()
            .scoped_client::<LoggerRpcClientFactory<BaseController>>(1, 1, String::new());
        tokio::time::timeout(
            Duration::from_secs(1),
            logger.get_logger_config(BaseController::default(), GetLoggerConfigRequest::default()),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    async fn explicit_rx_timeout_still_disconnects_idle_management_client() {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (accepted, receiver) = mpsc::channel(1);
        accepted.send(server_tunnel).await.unwrap();
        let server = ApiRpcServer::from_tunnel(
            TestListener {
                url: "ring://management-timeout-test".parse().unwrap(),
                accepted: receiver,
            },
            Arc::new(native_instance_manager()),
        )
        .with_rx_timeout(Some(Duration::from_millis(100)))
        .serve()
        .await
        .unwrap();

        let client = BidirectRpcManager::new();
        client.run_with_tunnel(client_tunnel);
        call_logger_rpc(&client).await;

        tokio::time::timeout(Duration::from_secs(2), client.wait())
            .await
            .unwrap();
        assert!(!client.is_running());
        drop(server);
        drop(accepted);
    }
}
