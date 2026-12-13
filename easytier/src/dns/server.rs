use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use easytier_core::gateway::HijackStack;
use easytier_core::instance::CorePacketPlane;
use easytier_core::socket::{NetNamespace, SocketContext};
use educe::Educe;
use guarden::guarded;
use hickory_net::runtime::Time;
use hickory_proto::op::{Message, Metadata, OpCode, Query, ResponseCode};
use hickory_proto::rr::{LowerName, RData, Record, RecordType};
use hickory_server::{
    Server,
    server::{Request, RequestHandler, ResponseInfo, Tcp, Udp},
    zone_handler::{Catalog, MessageResponseBuilder},
};
#[cfg(all(feature = "tun", not(mobile)))]
use indexmap::IndexSet;
use parking_lot::RwLock;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;
#[cfg(all(feature = "tun", not(mobile)))]
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, instrument};

use crate::common::global_ctx::ArcGlobalCtx;
use crate::dns::node_mgr::DnsNodeMgr;
#[cfg(mobile)]
use crate::dns::smoltcp::{SmolTcpListener, SmolUdpSocket};
#[cfg(all(feature = "tun", not(mobile)))]
use crate::dns::system;
use crate::instance::runtime_host::TunNicState;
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

    /// A response to the original request, with `answers` merged in front of
    /// the final message's answers. `None` means there is no final message and
    /// the response is a `ServFail`.
    fn response(request: &Request, message: Option<&Message>, answers: &[Record]) -> ResponseInfo {
        let mut metadata = Metadata::response_from_request(&request.metadata);
        let builder = MessageResponseBuilder::from_message_request(request);

        match message {
            Some(msg) => {
                metadata.response_code = msg.metadata.response_code;
                metadata.authoritative = msg.metadata.authoritative;
                builder
                    .build(
                        metadata,
                        answers.iter().chain(&msg.answers),
                        &msg.authorities,
                        [],
                        &msg.additionals,
                    )
                    .encode(request.protocol())
            }
            None => {
                metadata.response_code = ResponseCode::ServFail;
                metadata.authoritative = false;
                builder
                    .build(metadata, answers, [], [], [])
                    .encode(request.protocol())
            }
        }
    }
}

/// A client query may be sent to the catalog more than once when the
/// answer needs another lookup, e.g. a cross-zone CNAME target.
const MAX_RESOLUTION_DEPTH: usize = 8;

#[async_trait::async_trait]
impl RequestHandler for DynamicCatalog {
    async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
        let catalog = self.inner.read().await;
        let query_type = request.query().query_type();
        if request.metadata.op_code != OpCode::Query
            || !request.metadata.recursion_desired
            || matches!(
                query_type,
                RecordType::CNAME | RecordType::ANY | RecordType::AXFR | RecordType::IXFR
            )
        {
            return catalog.handle_request::<T>(request).await;
        }

        let mut follow_up = None;
        let mut answers = Vec::new();
        let mut seen = HashSet::new();

        for _ in 0..MAX_RESOLUTION_DEPTH {
            let info = catalog
                .handle_request::<T>(follow_up.as_ref().unwrap_or(request))
                .await;
            let Ok(message) = Message::from_vec(&info.bytes) else {
                return info;
            };

            let Some(target) = ('target: {
                if message.metadata.response_code != ResponseCode::NoError {
                    break 'target None;
                }

                let mut target = None;
                for record in &message.answers {
                    if record.record_type() == query_type {
                        break 'target None;
                    }
                    if let RData::CNAME(cname) = &record.data {
                        target = Some(&cname.0);
                    }
                }
                target.cloned()
            }) else {
                return if answers.is_empty() {
                    info
                } else {
                    Self::response(request, Some(&message), &answers)
                };
            };

            if seen.is_empty() {
                seen.insert(request.query().name().clone());
            }
            if !seen.insert(LowerName::from(&target)) {
                return Self::response(request, None, &answers);
            }

            answers.extend(message.answers);

            let mut next = Message::query();
            next.metadata = request.metadata;
            next.queries.push(Query::new(target, query_type));
            next.edns = request.edns.clone();

            let Some(next) = next.to_vec().ok().and_then(|bytes| {
                Request::from_bytes(bytes, request.src(), request.protocol()).ok()
            }) else {
                return info;
            };
            follow_up = Some(next);
        }

        Self::response(request, None, &answers)
    }
}

const DNS_SERVER_TCP_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(all(feature = "tun", not(mobile)))]
const DNS_SYSTEM_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Educe)]
#[educe(Debug)]
pub(crate) struct DnsServer {
    mgr: Arc<DnsNodeMgr>,
    #[educe(Debug(ignore))]
    tun: TunNicState,
    #[cfg(mobile)]
    #[educe(Debug(ignore))]
    packet_plane: Arc<CorePacketPlane>,
    global_ctx: ArcGlobalCtx,

    #[educe(Debug(ignore))]
    catalog: DynamicCatalog,
    runtime: Arc<Mutex<Option<CancellableTask>>>,
    #[cfg(mobile)]
    #[educe(Debug(ignore))]
    smoltcp_stack: Arc<Mutex<Option<HijackStack>>>,
    bindings: RwLock<HashSet<NameServerAddr>>,

    addresses: RwLock<HashSet<NameServerAddr>>,
    listeners: RwLock<HashSet<NameServerAddr>>,

    #[cfg(all(feature = "tun", not(mobile)))]
    #[educe(Debug(ignore))]
    system_state: system::SystemDnsState,
}

impl DnsServer {
    #[cfg_attr(not(mobile), allow(unused_variables))]
    pub fn new(
        packet_plane: Arc<CorePacketPlane>,
        global_ctx: ArcGlobalCtx,
        tun: TunNicState,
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
            system_state: Default::default(),
        }
    }

    pub fn register(&self, rpc: &StandAloneServer<RuntimeRpcListener>) {
        rpc.registry()
            .register(DnsNodeMgrRpcServer::new_arc(self.mgr.clone()), "");
    }

    #[cfg(all(feature = "tun", not(mobile)))]
    async fn update_system(&self) -> anyhow::Result<()> {
        let Some(ifname) = self.tun.ifname().await else {
            self.system_state.close().await;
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
        let search_domains: Vec<String> = config
            .search_domain()
            .map(ToString::to_string)
            .into_iter()
            .collect();

        let mut match_domains: IndexSet<String> =
            config.match_domains().map(ToString::to_string).collect();
        match_domains.extend(
            self.mgr
                .iter_origins()
                .filter(|origin| !origin.is_root())
                .map(|origin| origin.to_string()),
        );
        let match_domains: Vec<String> = match_domains.into_iter().collect();

        if nameservers.is_empty() || match_domains.is_empty() {
            self.system_state.close().await;
            return Ok(());
        }

        let desired = system::OSConfig {
            nameservers,
            search_domains,
            match_domains,
        };

        self.system_state.apply(ifname, desired).await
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

        if let Some(old_runtime) = runtime.take() {
            old_runtime.stop(None).await?;
        }
        #[cfg(mobile)]
        {
            *self.smoltcp_stack.lock().await = None;
        }

        // On mobile the DNS addresses are served by a hijack stack on the
        // packet plane, so only the listeners bind on the host.
        #[cfg(mobile)]
        let stack = {
            let ips: HashSet<IpAddr> = addresses
                .iter()
                .map(NameServerAddr::ip)
                .filter(|ip| !ip.is_unspecified())
                .collect();
            if ips.is_empty() {
                None
            } else {
                let mtu = (self.global_ctx.get_flags().mtu as usize).max(1280);
                Some(HijackStack::attach(&self.packet_plane, ips, mtu).await)
            }
        };
        let endpoints = cfg_select! {
            mobile => {
                addresses
                    .into_iter()
                    .filter_map(|binding| stack.as_ref().map(|stack| (binding, Some(stack))))
                    .chain(listeners.into_iter().map(|binding| (binding, None)))
            }
            _ => { desired.into_iter().map(|binding| (binding, None::<&HijackStack>)) }
        };

        let mut server = Server::builder(self.catalog.clone()).build();
        let mut bound = HashSet::new();

        for (binding, stack) in endpoints {
            let addr = binding.socket_addr().expect("an endpoint carries a port");
            tracing::info!(
                ?binding,
                hijacked = stack.is_some(),
                "binding DNS server endpoint"
            );
            let bind_result = match (binding.protocol(), stack) {
                #[cfg(mobile)]
                (Some(Protocol::Tcp), Some(stack)) => stack
                    .tcp_bind(addr)
                    .await
                    .map(|listener| {
                        server.register(
                            Tcp::new(SmolTcpListener::new(listener))
                                .stream_timeout(Some(DNS_SERVER_TCP_TIMEOUT)),
                        );
                    })
                    .map_err(Into::into),
                #[cfg(mobile)]
                (Some(Protocol::Udp), Some(stack)) => stack
                    .udp_bind(addr)
                    .await
                    .map(|socket| {
                        server.register(Udp::new(SmolUdpSocket::new(socket)));
                    })
                    .map_err(Into::into),
                (Some(Protocol::Tcp), None) => bind::<TcpListener>()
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
                (Some(Protocol::Udp), None) => bind::<UdpSocket>()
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
        #[cfg(mobile)]
        {
            *self.smoltcp_stack.lock().await = stack;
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

        let current = self.ips();
        *self.addresses.write() = addresses;
        let ips = self.ips();
        self.tun.remove_ips(current.difference(&ips).copied()).await;
        self.tun.add_ips(ips.difference(&current).copied()).await;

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

    fn ips(&self) -> BTreeSet<IpAddr> {
        self.addresses
            .read()
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .map(|endpoint| endpoint.ip())
            .collect()
    }

    async fn watch_catalog(self: Arc<Self>) {
        let dirty = &self.mgr.dirty;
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
    }

    async fn watch_addresses(self: Arc<Self>) {
        let dirty = &self.mgr.dirty;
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
    }

    async fn watch_listeners(self: Arc<Self>) {
        let dirty = &self.mgr.dirty;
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
    }

    /// A new TUN device starts without our addresses: reapply them, then rebind.
    async fn watch_tun(self: Arc<Self>, mut installed: watch::Receiver<()>) {
        while installed.changed().await.is_ok() {
            self.tun.add_ips(self.ips()).await;
            if let Err(error) = self.rebind(true).await {
                tracing::error!(?error, "failed to rebind DNS server after TUN ready");
            }
        }
    }

    #[cfg(all(feature = "tun", not(mobile)))]
    async fn refresh_system(self: Arc<Self>) {
        let mut ticker = interval(DNS_SYSTEM_REFRESH_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            self.system_state.refresh().await;
        }
    }

    async fn close(&self) {
        #[cfg(all(feature = "tun", not(mobile)))]
        self.system_state.close().await;
        if let Some(runtime) = self.runtime.lock().await.take() {
            let _ = runtime.stop(Some(Duration::from_secs(1))).await;
        }
        #[cfg(mobile)]
        {
            *self.smoltcp_stack.lock().await = None;
        }
        self.tun.remove_ips(self.ips()).await;
    }

    #[instrument(skip_all, name = "DnsServer main loop")]
    pub async fn run(self: &Arc<Self>, token: CancellationToken) {
        guarded! {
            guard => [server = self.clone()]
            async move {
                server.close().await;
            }
        }

        // The reload loops apply to the current device; watch_tun takes later ones.
        let installed = self.tun.subscribe();

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            token.cancelled().await;
            tracing::info!("DnsServer received shutdown signal, exiting server loop");
        });
        tasks.spawn(self.clone().watch_catalog());
        tasks.spawn(self.clone().watch_addresses());
        tasks.spawn(self.clone().watch_listeners());
        tasks.spawn(self.clone().watch_tun(installed));
        #[cfg(all(feature = "tun", not(mobile)))]
        tasks.spawn(self.clone().refresh_system());

        tasks.join_next().await;
        tasks.shutdown().await;
        guard.trigger().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::zone::Zone;
    use crate::proto::core_config::{
        DnsRecordRaw, DnsRecordType, DnsZoneConfigRaw, RepeatedDnsRecordRaw,
        RepeatedDnsResponseCode,
    };
    use hickory_net::runtime::TokioTime;
    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::{Name, RecordType};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn record(name: &str, r#type: DnsRecordType, value: &str) -> DnsRecordRaw {
        DnsRecordRaw {
            name: name.to_owned(),
            r#type: r#type as i32,
            ttl: None,
            value: Some(value.to_owned()),
        }
    }

    fn zone(origin: &str, records: Vec<DnsRecordRaw>) -> Zone {
        Zone::try_from(&DnsZoneConfigRaw {
            origin: Some(origin.to_owned()),
            ttl: Some(60),
            records: Some(RepeatedDnsRecordRaw { items: records }),
            forwarders: None,
            fallthrough: Some(RepeatedDnsResponseCode { items: vec![] }),
            export: None,
        })
        .unwrap()
    }

    async fn catalog(zones: Vec<Zone>) -> DynamicCatalog {
        let mut catalog = Catalog::new();
        for zone in zones {
            catalog.upsert(
                zone.origin.clone(),
                vec![zone.create_memory_zone_handler().unwrap()],
            );
        }

        let dynamic = DynamicCatalog::new();
        dynamic.replace(catalog).await;
        dynamic
    }

    fn request(name: &str, rtype: RecordType) -> Request {
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message
            .queries
            .push(Query::new(Name::from_ascii(name).unwrap(), rtype));

        let mut bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut bytes);
        message.emit(&mut encoder).unwrap();
        Request::from_bytes(
            bytes,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            Protocol::Udp,
        )
        .unwrap()
    }

    fn answers(info: &ResponseInfo) -> Vec<Record> {
        Message::from_vec(&info.bytes).unwrap().answers
    }

    #[tokio::test]
    async fn resolves_cname_across_zones() {
        let catalog = catalog(vec![
            zone(
                "one.test",
                vec![record("cross", DnsRecordType::Cname, "target.two.test.")],
            ),
            zone(
                "two.test",
                vec![record("target", DnsRecordType::A, "10.8.8.8")],
            ),
        ])
        .await;

        let info = catalog
            .handle_request::<TokioTime>(&request("cross.one.test.", RecordType::A))
            .await;

        assert_eq!(info.header.response_code, ResponseCode::NoError);
        let answers = answers(&info);
        assert_eq!(answers.len(), 2);
        assert!(
            answers
                .iter()
                .any(|record| record.record_type() == RecordType::CNAME)
        );
        assert!(
            answers
                .iter()
                .any(|record| record.data.to_string() == "10.8.8.8")
        );
    }

    #[tokio::test]
    async fn does_not_follow_a_cname_query() {
        let catalog = catalog(vec![zone(
            "one.test",
            vec![record("cross", DnsRecordType::Cname, "target.two.test.")],
        )])
        .await;

        let info = catalog
            .handle_request::<TokioTime>(&request("cross.one.test.", RecordType::CNAME))
            .await;

        assert_eq!(info.header.response_code, ResponseCode::NoError);
        let answers = answers(&info);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].record_type(), RecordType::CNAME);
    }

    #[tokio::test]
    async fn stops_on_a_resolution_loop() {
        let catalog = catalog(vec![zone(
            "loop.test",
            vec![
                record("a", DnsRecordType::Cname, "b"),
                record("b", DnsRecordType::Cname, "a"),
            ],
        )])
        .await;

        let info = catalog
            .handle_request::<TokioTime>(&request("a.loop.test.", RecordType::A))
            .await;

        assert_eq!(info.header.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn preserves_nxdomain_with_its_cname_chain() {
        let catalog = catalog(vec![zone(
            "nx.test",
            vec![record("cross", DnsRecordType::Cname, "missing")],
        )])
        .await;

        let info = catalog
            .handle_request::<TokioTime>(&request("cross.nx.test.", RecordType::A))
            .await;

        assert_eq!(info.header.response_code, ResponseCode::NXDomain);
        let answers = answers(&info);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].record_type(), RecordType::CNAME);
    }
}
