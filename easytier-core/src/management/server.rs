use std::sync::Arc;

use cidr::IpCidr;

use crate::{
    instance::{
        CoreInstance, CoreInstanceHost,
        manager::{InstanceFactory, ProcessRuntimeProvider},
    },
    process_runtime::{CoreProcessRuntime, ProtectedTcpPortLease},
    proto::rpc_types::error::Error,
    rpc::{
        service_registry::ServiceRegistry,
        standalone::{RpcServerHook, StandAloneServer},
    },
    socket::SocketListener,
    tunnel::Tunnel,
};

#[cfg(feature = "management")]
use super::{ConfigFileStorage, InstanceMutationHooks, LoggerControl, register_management_rpc};
use super::{InstanceManager, ManagementRpcServerHook, register_read_only_management_rpc};

struct ManagementListener<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    server: StandAloneServer<L>,
    process_runtime: Arc<CoreProcessRuntime>,
}

impl<L> ManagementListener<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    fn new(listener: L, process_runtime: Arc<CoreProcessRuntime>) -> Self {
        let mut management = Self {
            server: StandAloneServer::new(listener),
            process_runtime,
        };
        // Persistent management clients (e.g. easytier-gui in service or remote mode)
        // do not send RPC heartbeats while idle; TCP keepalive handles dead peers.
        management.server.set_rx_timeout(None);
        if management.server.listener_url().scheme() == "tcp" {
            management.set_whitelist(None);
        }
        management
    }

    fn set_whitelist(&mut self, whitelist: Option<Vec<IpCidr>>) {
        let hook: Arc<dyn RpcServerHook> = Arc::new(ManagementRpcServerHook::new(whitelist));
        self.server.set_hook(hook);
    }

    async fn serve(&mut self) -> crate::proto::rpc_types::error::Result<()> {
        let process_runtime = self.process_runtime.clone();
        let binding_guard = protect_tcp_port(&process_runtime, &self.server.listener_url())?;
        self.server
            .serve_with_bound_listener(binding_guard, move |url| {
                protect_tcp_port(&process_runtime, url)
            })
            .await
    }

    fn set_rx_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.server.set_rx_timeout(timeout);
    }

    fn registry(&self) -> &ServiceRegistry {
        self.server.registry()
    }
}

impl<L> Drop for ManagementListener<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    fn drop(&mut self) {
        self.server.registry().unregister_all();
    }
}

fn protect_tcp_port(
    process_runtime: &CoreProcessRuntime,
    url: &url::Url,
) -> Result<Option<ProtectedTcpPortLease>, Error> {
    match (url.scheme(), url.port()) {
        ("tcp", Some(0) | None) => Err(anyhow::anyhow!(
            "management TCP listener requires a concrete protected port before binding"
        )
        .into()),
        ("tcp", Some(port)) => Ok(Some(process_runtime.protect_tcp_port(port))),
        _ => Ok(None),
    }
}

#[cfg(feature = "management")]
pub struct ManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    listener: ManagementListener<L>,
}

#[cfg(feature = "management")]
impl<L> ManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub fn new<F, H>(
        listener: L,
        instances: Arc<InstanceManager<F>>,
        hooks: Arc<dyn InstanceMutationHooks>,
        storage: Arc<dyn ConfigFileStorage>,
        logger: Arc<dyn LoggerControl>,
    ) -> Self
    where
        F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()> + ProcessRuntimeProvider,
        F::Error: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static,
        H: CoreInstanceHost,
    {
        let server = ManagementListener::new(listener, instances.process_runtime());
        register_management_rpc(instances, server.registry(), hooks, storage, logger);
        Self { listener: server }
    }

    /// Enables CIDR authorization for IP-based management transports.
    /// Non-IP local transports intentionally keep the server default.
    pub fn set_whitelist(&mut self, whitelist: Option<Vec<IpCidr>>) {
        self.listener.set_whitelist(whitelist);
    }

    pub async fn serve(&mut self) -> crate::proto::rpc_types::error::Result<()> {
        self.listener.serve().await
    }

    pub fn with_rx_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.listener.set_rx_timeout(timeout);
        self
    }

    pub fn set_rx_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.listener.set_rx_timeout(timeout);
    }

    pub fn registry(&self) -> &ServiceRegistry {
        self.listener.registry()
    }
}

pub struct ReadOnlyManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    listener: ManagementListener<L>,
}

impl<L> ReadOnlyManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub fn new<F, H>(listener: L, instances: Arc<InstanceManager<F>>) -> Self
    where
        F: InstanceFactory<Instance = CoreInstance<H>> + ProcessRuntimeProvider,
        H: CoreInstanceHost,
    {
        let server = ManagementListener::new(listener, instances.process_runtime());
        register_read_only_management_rpc(instances, server.registry());
        Self { listener: server }
    }

    pub fn set_whitelist(&mut self, whitelist: Option<Vec<IpCidr>>) {
        self.listener.set_whitelist(whitelist);
    }

    pub async fn serve(&mut self) -> crate::proto::rpc_types::error::Result<()> {
        self.listener.serve().await
    }

    pub fn set_rx_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.listener.set_rx_timeout(timeout);
    }
}

#[cfg(all(test, not(target_os = "wasi")))]
mod tests {
    use std::{fmt, sync::Arc, time::Duration};

    #[cfg(feature = "management")]
    use easytier_proto::api::logger::{GetLoggerConfigRequest, LoggerRpc, LoggerRpcClientFactory};
    use easytier_proto::{
        api::instance::{ListPeerRequest, PeerManageRpc, PeerManageRpcClientFactory},
        rpc_types::{controller::BaseController, error::Error},
    };
    use tokio::sync::mpsc;

    #[cfg(feature = "management")]
    use super::ManagementServer;
    use super::{InstanceManager, ReadOnlyManagementServer};
    #[cfg(feature = "management")]
    use crate::management::{UnsupportedConfigFileStorage, UnsupportedLoggerControl};
    use crate::{
        config::toml::TomlConfig,
        foundation::time::timeout,
        host::testkit::TestHost,
        instance::{
            CoreInstance,
            manager::{InstanceFactory, ProcessRuntimeProvider},
        },
        process_runtime::CoreProcessRuntime,
        rpc::bidirect::BidirectRpcManager,
        socket::SocketListener,
        tunnel::{Tunnel, ring::create_ring_tunnel_pair},
    };

    struct TestFactory(Arc<CoreProcessRuntime>);

    impl InstanceFactory for TestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            _config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            unreachable!("idle timeout tests do not create instances")
        }
    }

    impl ProcessRuntimeProvider for TestFactory {
        fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
            self.0.clone()
        }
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

    fn test_instances() -> Arc<InstanceManager<TestFactory>> {
        Arc::new(InstanceManager::new(
            TestFactory(CoreProcessRuntime::new()),
            Some(tokio::runtime::Handle::current()),
        ))
    }

    async fn call_list_peer_rpc(client: &BidirectRpcManager) {
        let peer_manage = client
            .rpc_client()
            .scoped_client::<PeerManageRpcClientFactory<BaseController>>(1, 1, String::new());
        let result = timeout(
            Duration::from_secs(1),
            peer_manage.list_peer(BaseController::default(), ListPeerRequest::default()),
        )
        .await
        .unwrap();
        match result {
            Err(Error::ExecutionError(error)) => {
                assert!(
                    error
                        .to_string()
                        .contains("No instance matches the selector"),
                    "unexpected list_peer error: {error:#}"
                );
            }
            other => panic!("expected server execution error for empty manager, got {other:?}"),
        }
    }

    #[cfg(feature = "management")]
    async fn call_logger_rpc(client: &BidirectRpcManager) {
        let logger = client
            .rpc_client()
            .scoped_client::<LoggerRpcClientFactory<BaseController>>(1, 1, String::new());
        timeout(
            Duration::from_secs(1),
            logger.get_logger_config(BaseController::default(), GetLoggerConfigRequest::default()),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn read_only_management_server_keeps_idle_client_alive_past_65s() {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (accepted, receiver) = mpsc::channel(1);
        accepted.send(server_tunnel).await.unwrap();
        let mut server = ReadOnlyManagementServer::new(
            TestListener {
                url: "ring://readonly-management-idle-test".parse().unwrap(),
                accepted: receiver,
            },
            test_instances(),
        );
        server.serve().await.unwrap();

        let client = BidirectRpcManager::new();
        client.run_with_tunnel(client_tunnel);
        call_list_peer_rpc(&client).await;

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(65)).await;
        tokio::task::yield_now().await;

        assert!(client.is_running());
        call_list_peer_rpc(&client).await;
        drop(server);
        drop(accepted);
    }

    #[cfg(feature = "management")]
    #[tokio::test(start_paused = true)]
    async fn management_server_keeps_idle_client_alive_past_65s() {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (accepted, receiver) = mpsc::channel(1);
        accepted.send(server_tunnel).await.unwrap();
        let mut server = ManagementServer::new(
            TestListener {
                url: "ring://management-idle-test".parse().unwrap(),
                accepted: receiver,
            },
            test_instances(),
            Arc::new(()),
            Arc::new(UnsupportedConfigFileStorage),
            Arc::new(UnsupportedLoggerControl),
        );
        server.serve().await.unwrap();

        let client = BidirectRpcManager::new();
        client.run_with_tunnel(client_tunnel);
        call_logger_rpc(&client).await;

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(65)).await;
        tokio::task::yield_now().await;

        assert!(client.is_running());
        call_logger_rpc(&client).await;
        drop(server);
        drop(accepted);
    }

    #[cfg(feature = "management")]
    #[tokio::test(start_paused = true)]
    async fn management_server_explicit_rx_timeout_disconnects_idle_client() {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (accepted, receiver) = mpsc::channel(1);
        accepted.send(server_tunnel).await.unwrap();
        let mut server = ManagementServer::new(
            TestListener {
                url: "ring://management-timeout-test".parse().unwrap(),
                accepted: receiver,
            },
            test_instances(),
            Arc::new(()),
            Arc::new(UnsupportedConfigFileStorage),
            Arc::new(UnsupportedLoggerControl),
        )
        .with_rx_timeout(Some(Duration::from_secs(5)));
        server.serve().await.unwrap();

        let client = BidirectRpcManager::new();
        client.run_with_tunnel(client_tunnel);
        call_logger_rpc(&client).await;

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;

        timeout(Duration::from_secs(1), client.wait())
            .await
            .unwrap();
        assert!(!client.is_running());
        drop(server);
        drop(accepted);
    }
}
