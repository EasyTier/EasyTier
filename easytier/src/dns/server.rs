use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

use easytier_core::instance::CorePacketPlane;
use easytier_core::socket::{NetNamespace, SocketContext};
use educe::Educe;
use guarden::guarded;
use hickory_net::runtime::Time;
use hickory_server::{
    Server,
    server::{Request, RequestHandler, ResponseInfo, Tcp, Udp},
    zone_handler::Catalog,
};
#[cfg(all(feature = "tun", not(mobile)))]
use indexmap::IndexSet;
use parking_lot::RwLock;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
#[cfg(all(feature = "tun", not(mobile)))]
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, instrument};

use crate::common::global_ctx::ArcGlobalCtx;
use crate::dns::node_mgr::DnsNodeMgr;
#[cfg(all(feature = "tun", not(mobile)))]
use crate::dns::system;
use crate::instance::runtime_host::DnsTunHandle;
use crate::proto::dns::DnsNodeMgrRpcServer;
use crate::proto::rpc::standalone::{RuntimeRpcListener, StandAloneServer};
use crate::tunnel::common::{BindDev, bind};
use crate::utils::task::CancellableTask;
use easytier_core::config::dns::NameServerAddr;
use hickory_net::xfer::Protocol;

#[derive(Clone)]
struct DynamicCatalog {
    inner: Arc<tokio::sync::RwLock<Catalog>>,
}

impl DynamicCatalog {
    fn new() -> Self {
        Self {
            inner: Arc::new(tokio::sync::RwLock::new(Catalog::new())),
        }
    }

    async fn replace(&self, new: Catalog) {
        *self.inner.write().await = new;
    }
}

#[async_trait::async_trait]
impl RequestHandler for DynamicCatalog {
    async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
        self.inner.read().await.handle_request::<T>(request).await
    }
}

const DNS_SERVER_TCP_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(all(feature = "tun", not(mobile)))]
const DNS_SYSTEM_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Educe)]
#[educe(Debug)]
pub(crate) struct DnsServer {
    mgr: Arc<DnsNodeMgr>,
    tun: DnsTunHandle,
    #[cfg(mobile)]
    #[educe(Debug(ignore))]
    packet_plane: Arc<CorePacketPlane>,
    global_ctx: ArcGlobalCtx,

    #[educe(Debug(ignore))]
    catalog: DynamicCatalog,
    runtime: Arc<Mutex<Option<CancellableTask>>>,
    #[cfg(mobile)]
    #[educe(Debug(ignore))]
    smoltcp_stack: Arc<Mutex<Option<crate::dns::smoltcp::DnsSmoltcpStack>>>,
    bindings: RwLock<HashSet<NameServerAddr>>,

    addresses: RwLock<HashSet<NameServerAddr>>,
    listeners: RwLock<HashSet<NameServerAddr>>,

    #[cfg(all(feature = "tun", not(mobile)))]
    #[educe(Debug(ignore))]
    system_state: system::SystemDnsSlot,
}

impl DnsServer {
    #[cfg_attr(not(mobile), allow(unused_variables))]
    pub fn new(
        packet_plane: Arc<CorePacketPlane>,
        global_ctx: ArcGlobalCtx,
        tun: DnsTunHandle,
    ) -> Self {
        let socket_context = SocketContext::default()
            .with_socket_mark(global_ctx.get_flags().socket_mark)
            .with_netns(global_ctx.net_ns.name().map(NetNamespace::new));

        Self {
            mgr: Arc::new(DnsNodeMgr::with_socket_context(socket_context)),
            tun,
            #[cfg(mobile)]
            packet_plane,
            global_ctx,
            catalog: DynamicCatalog::new(),
            runtime: Arc::new(Mutex::new(None)),
            #[cfg(mobile)]
            smoltcp_stack: Arc::new(Mutex::new(None)),
            bindings: Default::default(),
            addresses: Default::default(),
            listeners: Default::default(),
            #[cfg(all(feature = "tun", not(mobile)))]
            system_state: system::SystemDnsState::slot(),
        }
    }

    pub fn register(&self, rpc: &StandAloneServer<RuntimeRpcListener>) {
        rpc.registry()
            .register(DnsNodeMgrRpcServer::new_arc(self.mgr.clone()), "");
    }

    #[cfg(all(feature = "tun", not(mobile)))]
    async fn update_system(&self) -> anyhow::Result<()> {
        let Some(ifname) = self.tun.ifname().await else {
            system::SystemDnsState::close(&self.system_state).await;
            return Ok(());
        };

        let nameservers: Vec<String> = {
            let bound = self.bindings.read();
            self.addresses
                .read()
                .iter()
                .flat_map(NameServerAddr::endpoints)
                .filter(|endpoint| {
                    bound.contains(endpoint)
                        && endpoint.protocol() == Some(Protocol::Udp)
                        && endpoint.port() == Some(53)
                        && !endpoint.ip().is_unspecified()
                })
                .map(|endpoint| endpoint.ip().to_string())
                .collect::<IndexSet<_>>()
                .into_iter()
                .collect()
        };

        let config = self.global_ctx.config.get_dns().unwrap_or_default();
        let search_domains: Vec<String> = (!config.domain.is_root())
            .then(|| config.domain.to_string())
            .into_iter()
            .collect();

        let mut match_domains: IndexSet<String> = search_domains.iter().cloned().collect();
        match_domains.extend(
            config
                .zones
                .iter()
                .filter(|zone| !zone.origin.is_root())
                .map(|zone| zone.origin.to_string()),
        );
        match_domains.extend(
            self.mgr
                .iter_origins()
                .filter(|origin| !origin.is_root())
                .map(|origin| origin.to_string()),
        );
        let match_domains: Vec<String> = match_domains.into_iter().collect();

        if nameservers.is_empty() || match_domains.is_empty() {
            system::SystemDnsState::close(&self.system_state).await;
            return Ok(());
        }

        let desired = system::OSConfig {
            nameservers,
            search_domains,
            match_domains,
        };

        system::SystemDnsState::apply(&self.system_state, ifname, desired).await
    }

    #[instrument(skip_all)]
    async fn rebind(&self, force: bool) -> anyhow::Result<bool> {
        let mut runtime = self.runtime.lock().await;

        let addresses: HashSet<NameServerAddr> = self
            .addresses
            .read()
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .collect();
        let listeners: HashSet<NameServerAddr> = self
            .listeners
            .read()
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .collect();
        let desired: HashSet<NameServerAddr> = addresses.union(&listeners).copied().collect();

        if !force && *self.bindings.read() == desired {
            tracing::debug!("DNS bindings unchanged, skipping rebind");
            return Ok(false);
        }

        #[cfg(not(mobile))]
        let desired_host = desired;
        #[cfg(mobile)]
        let (desired_smoltcp, desired_host) = (addresses, listeners);

        if let Some(old_runtime) = runtime.take() {
            old_runtime.stop(None).await?;
        }
        #[cfg(mobile)]
        {
            *self.smoltcp_stack.lock().await = None;
        }

        let mut server = Server::builder(self.catalog.clone()).build();
        let mut bound = HashSet::new();

        #[cfg(mobile)]
        if !desired_smoltcp.is_empty() {
            let ips: HashSet<std::net::IpAddr> = desired_smoltcp
                .iter()
                .map(NameServerAddr::ip)
                .filter(|ip| !ip.is_unspecified())
                .collect();
            if !ips.is_empty() {
                let mtu = (self.global_ctx.get_flags().mtu as usize).max(1280);
                let stack =
                    crate::dns::smoltcp::DnsSmoltcpStack::attach(&self.packet_plane, ips, mtu)
                        .await;
                bound.extend(
                    stack
                        .bind(&mut server, desired_smoltcp, DNS_SERVER_TCP_TIMEOUT)
                        .await,
                );
                *self.smoltcp_stack.lock().await = Some(stack);
            }
        }

        for binding in desired_host {
            let addr = binding.socket_addr().expect("an endpoint carries a port");
            tracing::info!(?binding, "binding DNS server endpoint");
            let bind_result = match binding.protocol() {
                Some(Protocol::Tcp) => bind::<TcpListener>()
                    .addr(addr)
                    .dev(BindDev::Disabled)
                    .only_v6(addr.is_ipv6())
                    .net_ns(self.global_ctx.net_ns.clone())
                    .call()
                    .await
                    .map(|listener| {
                        server.register(
                            Tcp::new(listener).stream_timeout(Some(DNS_SERVER_TCP_TIMEOUT)),
                        );
                    }),
                Some(Protocol::Udp) => bind::<UdpSocket>()
                    .addr(addr)
                    .dev(BindDev::Disabled)
                    .only_v6(addr.is_ipv6())
                    .net_ns(self.global_ctx.net_ns.clone())
                    .call()
                    .await
                    .map(|socket| {
                        server.register(Udp::new(socket));
                    }),
                _ => continue,
            };

            match bind_result {
                Ok(()) => {
                    bound.insert(binding);
                }
                Err(error) => {
                    tracing::error!(?addr, ?error, "failed to bind DNS server endpoint");
                }
            }
        }

        if !bound.is_empty() {
            let token = server.shutdown_token().clone();
            let handle = tokio::spawn(
                async move {
                    if let Err(error) = server.block_until_done().await {
                        tracing::error!(?error, "DNS server exited with error");
                    }
                }
                .instrument(tracing::info_span!("DNS server backend runtime")),
            );
            *runtime = Some(CancellableTask::with_handle(token, handle));
        }

        *self.bindings.write() = bound;
        drop(runtime);

        #[cfg(all(feature = "tun", not(mobile)))]
        if let Err(error) = self.update_system().await {
            tracing::error!(?error, "failed to update system DNS settings");
        }

        Ok(true)
    }

    #[instrument(skip_all)]
    async fn reload_addresses(&self) -> anyhow::Result<()> {
        let addresses: HashSet<NameServerAddr> = self.mgr.iter_addresses().collect();

        if *self.addresses.read() == addresses {
            tracing::debug!("DNS addresses unchanged, skipping reload");
            return Ok(());
        }
        tracing::info!(?addresses, "reloading DNS addresses");

        let ips: BTreeSet<std::net::IpAddr> = addresses
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .map(|endpoint| endpoint.ip())
            .collect();
        self.tun.set_dns_ips(ips).await;

        *self.addresses.write() = addresses;

        self.rebind(false).await?;

        Ok(())
    }

    #[instrument(skip_all)]
    async fn reload_listeners(&self) -> anyhow::Result<()> {
        let listeners: HashSet<NameServerAddr> = self.mgr.iter_listeners().collect();

        if *self.listeners.read() == listeners {
            tracing::debug!("DNS listeners unchanged, skipping reload");
            return Ok(());
        }
        tracing::info!(?listeners, "reloading DNS listeners");

        *self.listeners.write() = listeners;

        self.rebind(false).await?;

        Ok(())
    }

    #[instrument(skip_all, name = "DnsServer main loop")]
    pub async fn run(&self, token: CancellationToken) {
        let dirty = &self.mgr.dirty;

        #[cfg(all(feature = "tun", not(mobile)))]
        guarded! {
            system_guard => [
                system_state = self.system_state.clone(),
            ]
            async move {
                system::SystemDnsState::close(&system_state).await;
            }
        }

        guarded! {
            tun_guard => [
                tun = self.tun.clone(),
            ]
            async move {
                tun.set_dns_ips(BTreeSet::new()).await;
            }
        }

        #[cfg(mobile)]
        guarded! {
            smoltcp_guard => [
                smoltcp_stack = self.smoltcp_stack.clone(),
            ]
            async move {
                *smoltcp_stack.lock().await = None;
            }
        }

        guarded! {
            runtime_guard => [
                runtime = self.runtime.clone(),
            ]
            async move {
                if let Some(runtime) = runtime.lock().await.take() {
                    let _ = runtime.stop(Some(Duration::from_secs(1))).await;
                }
            }
        }

        let reload_catalog = async {
            loop {
                dirty.catalog.wait().await;
                if dirty.catalog.reset() {
                    self.catalog.replace(self.mgr.catalog()).await;
                    #[cfg(all(feature = "tun", not(mobile)))]
                    if let Err(error) = self.update_system().await {
                        tracing::error!(
                            ?error,
                            "failed to update system DNS settings after catalog reload"
                        );
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };

        let reload_addresses = async {
            loop {
                dirty.addresses.wait().await;
                if dirty.addresses.reset()
                    && let Err(error) = self.reload_addresses().await
                {
                    tracing::error!(?error, "failed to reload DNS addresses");
                    dirty.addresses.mark();
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };

        let reload_listeners = async {
            loop {
                dirty.listeners.wait().await;
                if dirty.listeners.reset()
                    && let Err(error) = self.reload_listeners().await
                {
                    tracing::error!(?error, "failed to reload DNS listeners");
                    dirty.listeners.mark();
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };

        let watch_tun = async {
            loop {
                self.tun.notified().await;
                if let Err(error) = self.rebind(true).await {
                    tracing::error!(?error, "failed to rebind DNS server after TUN ready");
                }
            }
        };

        let refresh_system = async {
            #[cfg(all(feature = "tun", not(mobile)))]
            {
                let mut ticker = interval(DNS_SYSTEM_REFRESH_INTERVAL);
                ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    system::SystemDnsState::refresh(&self.system_state).await;
                }
            }
            #[cfg(not(all(feature = "tun", not(mobile))))]
            std::future::pending::<()>().await
        };

        tokio::select! {
            _ = token.cancelled() => {
                tracing::info!("DnsServer received shutdown signal, exiting server loop");
            }
            _ = reload_catalog => {}
            _ = reload_addresses => {}
            _ = reload_listeners => {}
            _ = watch_tun => {}
            _ = refresh_system => {}
        }

        #[cfg(all(feature = "tun", not(mobile)))]
        system_guard.trigger().await;
        runtime_guard.trigger().await;
        #[cfg(mobile)]
        smoltcp_guard.trigger().await;
        tun_guard.trigger().await;
    }
}
