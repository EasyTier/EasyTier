use anyhow::{Context, Result};
use hickory_proto::rr;
use hickory_proto::rr::{LowerName, RecordType};
#[cfg(target_os = "linux")]
use hickory_resolver::config::NameServerConfigGroup;
use hickory_resolver::config::ResolverOpts;
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::system_conf::read_system_conf;
use hickory_server::ServerFuture;
use hickory_server::authority::{
    AuthLookup, Authority, Catalog, LookupControlFlow, LookupOptions, LookupRecords,
    MessageRequest, UpdateResult, ZoneType,
};
use hickory_server::server::{Request, RequestHandler, RequestInfo, ResponseHandler, ResponseInfo};
use hickory_server::store::forwarder::ForwardConfig;
use hickory_server::store::{forwarder::ForwardAuthority, in_memory::InMemoryAuthority};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;
#[cfg(test)]
use tokio::sync::RwLockReadGuard;

use crate::common::dns::get_default_resolver_config;

use super::config::{GeneralConfig, Record, RunConfig};

#[cfg(target_os = "linux")]
struct ResolvConfForwarder {
    upstreams: Vec<ForwardAuthority<TokioConnectionProvider>>,
    rotation: Option<std::sync::atomic::AtomicUsize>,
    lookup_budget: Option<Duration>,
}

#[cfg(target_os = "linux")]
#[async_trait::async_trait]
impl Authority for ResolvConfForwarder {
    type Lookup = hickory_server::store::forwarder::ForwardLookup;

    fn zone_type(&self) -> ZoneType {
        ZoneType::External
    }

    fn is_axfr_allowed(&self) -> bool {
        false
    }

    async fn update(&self, request: &MessageRequest) -> UpdateResult<bool> {
        self.upstreams[0].update(request).await
    }

    fn origin(&self) -> &LowerName {
        self.upstreams[0].origin()
    }

    async fn lookup(
        &self,
        name: &LowerName,
        record_type: RecordType,
        options: LookupOptions,
    ) -> LookupControlFlow<Self::Lookup> {
        use hickory_proto::{ProtoError, ProtoErrorKind, op::ResponseCode};
        use hickory_server::authority::LookupError;

        let start = self.rotation.as_ref().map_or(0, |rotation| {
            rotation.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.upstreams.len()
        });
        for upstream in self
            .upstreams
            .iter()
            .cycle()
            .skip(start)
            .take(self.upstreams.len())
        {
            let lookup = upstream.lookup(name, record_type, options);
            let result = if let Some(budget) = self.lookup_budget {
                match tokio::time::timeout(budget, lookup).await {
                    Ok(result) => result,
                    Err(_) => continue,
                }
            } else {
                lookup.await
            };
            if let LookupControlFlow::Continue(Err(LookupError::ResolveError(error))) = &result
                && !matches!(
                    error.proto().map(ProtoError::kind),
                    Some(
                        ProtoErrorKind::NoRecordsFound {
                            response_code: ResponseCode::NXDomain,
                            ..
                        } | ProtoErrorKind::NoRecordsFound {
                            response_code: ResponseCode::NoError,
                            ns: None,
                            ..
                        } | ProtoErrorKind::NoRecordsFound {
                            response_code: ResponseCode::NoError,
                            soa: Some(_),
                            ..
                        }
                    )
                )
            {
                continue;
            }
            return result;
        }
        LookupControlFlow::Continue(Err(LookupError::ResponseCode(ResponseCode::ServFail)))
    }

    async fn search(
        &self,
        request: RequestInfo<'_>,
        options: LookupOptions,
    ) -> LookupControlFlow<Self::Lookup> {
        self.lookup(request.query.name(), request.query.query_type(), options)
            .await
    }

    async fn get_nsec_records(
        &self,
        name: &LowerName,
        options: LookupOptions,
    ) -> LookupControlFlow<Self::Lookup> {
        self.upstreams[0].get_nsec_records(name, options).await
    }
}

pub struct Server {
    server: ServerFuture<CatalogRequestHandler>,
    catalog: Arc<RwLock<Catalog>>,
    local_zones: LocalZones,
    general_config: GeneralConfig,
    udp_local_addr: Option<SocketAddr>,
}

type LocalZones = Arc<RwLock<BTreeMap<LowerName, Arc<InMemoryAuthority>>>>;

struct LocalAuthority {
    inner: Arc<InMemoryAuthority>,
    zones: LocalZones,
}

#[async_trait::async_trait]
impl Authority for LocalAuthority {
    type Lookup = AuthLookup;

    fn zone_type(&self) -> ZoneType {
        self.inner.zone_type()
    }

    fn is_axfr_allowed(&self) -> bool {
        self.inner.is_axfr_allowed()
    }

    async fn update(&self, update: &MessageRequest) -> UpdateResult<bool> {
        self.inner.update(update).await
    }

    fn origin(&self) -> &LowerName {
        self.inner.origin()
    }

    async fn lookup(
        &self,
        name: &LowerName,
        record_type: RecordType,
        options: LookupOptions,
    ) -> LookupControlFlow<Self::Lookup> {
        let result = self.inner.lookup(name, record_type, options).await;
        if !matches!(record_type, RecordType::A | RecordType::AAAA) {
            return result;
        }
        let LookupControlFlow::Continue(Ok(AuthLookup::Records {
            answers: LookupRecords::Records { records, .. },
            ..
        })) = &result
        else {
            return result;
        };
        if records.record_type() != RecordType::CNAME {
            return result;
        }

        // Hickory puts CNAME targets in ADDITIONAL. Follow only the actual
        // address chain, selecting the most specific local zone at each hop.
        let zones = self.zones.read().await;
        let mut records = records.clone();
        let mut chain = Vec::new();
        let mut visited = HashSet::from([name.clone()]);
        loop {
            let Some(target) = records
                .records_without_rrsigs()
                .next()
                .and_then(|record| record.data().as_cname())
                .map(|cname| LowerName::from(&cname.0))
            else {
                return result;
            };
            if !visited.insert(target.clone()) {
                return result;
            }
            chain.push(records);

            let mut origin = target.clone();
            let authority = loop {
                if let Some(authority) = zones.get(&origin) {
                    break authority;
                }
                if origin.is_root() {
                    return result;
                }
                origin = origin.base_name();
            };
            let LookupControlFlow::Continue(Ok(AuthLookup::Records {
                answers:
                    LookupRecords::Records {
                        records: answer, ..
                    },
                ..
            })) = authority.lookup(&target, record_type, options).await
            else {
                // Preserve the original partial answer for unresolved chains.
                return result;
            };
            records = answer;
            if records.record_type() == record_type {
                chain.push(records);
                return LookupControlFlow::Continue(Ok(AuthLookup::answers(
                    LookupRecords::many(options, chain),
                    None,
                )));
            }
            if records.record_type() != RecordType::CNAME {
                return result;
            }
        }
    }

    async fn search(
        &self,
        request: RequestInfo<'_>,
        options: LookupOptions,
    ) -> LookupControlFlow<Self::Lookup> {
        let query = request.query;
        if matches!(query.query_type(), RecordType::A | RecordType::AAAA) {
            self.lookup(query.name(), query.query_type(), options).await
        } else {
            self.inner.search(request, options).await
        }
    }

    async fn get_nsec_records(
        &self,
        name: &LowerName,
        options: LookupOptions,
    ) -> LookupControlFlow<Self::Lookup> {
        self.inner.get_nsec_records(name, options).await
    }
}

struct CatalogRequestHandler {
    catalog: Arc<RwLock<Catalog>>,
}

impl CatalogRequestHandler {
    fn new(catalog: Arc<RwLock<Catalog>>) -> CatalogRequestHandler {
        // let system_conf = read_system_conf();
        // let recursor = match system_conf {
        //     Ok((conf, _)) => RecursorBuilder::default().build(conf),
        //     Err(_) => RecursorBuilder::default().build(get_default_resolver_config()),
        // }
        // // policy is security unware, this will never return an error
        // .unwrap();

        Self { catalog }
    }
}

#[async_trait::async_trait]
impl RequestHandler for CatalogRequestHandler {
    async fn handle_request<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        select_authority(&self.catalog, request)
            .await
            .catalog
            .handle_request(request, response_handle)
            .await
    }
}

pub(super) struct SelectedAuthority {
    pub catalog: Catalog,
    pub forwarding: bool,
}

async fn select_authority(catalog: &RwLock<Catalog>, request: &Request) -> SelectedAuthority {
    let mut selected = Catalog::new();
    let mut forwarding = false;
    if let Ok(info) = request.request_info() {
        let name = info.query.name();
        if let Some(authorities) = catalog.read().await.find(name).cloned() {
            forwarding = authorities
                .iter()
                .any(|authority| authority.zone_type() == ZoneType::External);
            selected.upsert(name.clone(), authorities);
        }
    }
    // Only authority selection needs the shared index. Upstream I/O must not
    // hold its lock or delay publication of a new batch.
    SelectedAuthority {
        catalog: selected,
        forwarding,
    }
}

pub fn build_authority(origin: &rr::LowerName, records: &[Record]) -> Result<InMemoryAuthority> {
    let zone = rr::Name::from(origin);
    let mut authority = InMemoryAuthority::empty(zone, ZoneType::Primary, false);
    for record in records.iter() {
        let r = record.try_into()?;
        authority.upsert_mut(r, 0);
    }
    Ok(authority)
}

impl Server {
    pub fn new(config: RunConfig) -> Self {
        Self::try_new(config).unwrap()
    }

    fn try_new(config: RunConfig) -> Result<Self> {
        let mut catalog = Catalog::new();
        let mut authorities = BTreeMap::new();
        for (domain, records) in config.zones().iter() {
            let zone = rr::Name::from_str(domain.as_str())?;
            let lower = zone.clone().into();
            let authority = Arc::new(build_authority(&lower, records)?);
            authorities.insert(lower, authority);
        }
        let local_zones = Arc::new(RwLock::new(authorities.clone()));
        for (origin, inner) in authorities {
            catalog.upsert(
                origin,
                vec![Arc::new(LocalAuthority {
                    inner,
                    zones: local_zones.clone(),
                })],
            );
        }

        // use forwarder authority for the root zone
        // A persistent file takeover must recover the original resolver before
        // reading it. Its owner installs this same root authority after election.
        if !config.defer_system_forwarder() {
            let system_conf = read_system_conf()
                .unwrap_or((get_default_resolver_config(), ResolverOpts::default()));
            let forward_config = ForwardConfig {
                name_servers: system_conf
                    .0
                    .name_servers()
                    .iter()
                    .filter(|&x| {
                        !config.excluded_forward_nameservers().iter().any(|address| {
                            address.to_canonical() == x.socket_addr.ip().to_canonical()
                        })
                    })
                    .cloned()
                    .collect::<Vec<_>>()
                    .into(),
                options: Some(system_conf.1),
            };
            let auth = ForwardAuthority::builder_with_config(
                forward_config,
                TokioConnectionProvider::default(),
            )
            .build()
            .unwrap();

            catalog.upsert(rr::Name::from_str(".")?.into(), vec![Arc::new(auth)]);
        }

        let catalog = Arc::new(RwLock::new(catalog));
        let handler = CatalogRequestHandler::new(catalog.clone());
        let server = ServerFuture::new(handler);

        Ok(Self {
            server,
            catalog,
            local_zones,
            general_config: config.general().clone(),
            udp_local_addr: None,
        })
    }

    #[cfg(test)]
    pub fn udp_local_addr(&self) -> Option<SocketAddr> {
        self.udp_local_addr
    }

    pub async fn register_udp_socket(&mut self, address: String) -> Result<SocketAddr> {
        let bind_addr = SocketAddr::from_str(&address)
            .with_context(|| format!("DNS Server failed to parse address {}", address))?;
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .with_context(|| {
            format!(
                "DNS Server failed to create UDP socket for address {}",
                address
            )
        })?;
        socket2::SockRef::from(&socket)
            .set_reuse_address(true)
            .with_context(|| {
                format!(
                    "DNS Server failed to set reuse address on socket {}",
                    address
                )
            })?;
        socket.bind(&bind_addr.into()).with_context(|| {
            format!("DNS Server failed to bind socket to address {}", bind_addr)
        })?;
        socket
            .set_nonblocking(true)
            .with_context(|| "DNS Server failed to set socket to non-blocking".to_string())?;
        let socket = UdpSocket::from_std(socket.into()).with_context(|| {
            format!(
                "DNS Server failed to convert socket to UdpSocket for address {}",
                address
            )
        })?;

        let local_addr = socket
            .local_addr()
            .with_context(|| "DNS Server failed to get local address".to_string())?;
        self.server.register_socket(socket);

        Ok(local_addr)
    }

    pub async fn run(&mut self) -> Result<()> {
        if let Some(address) = self.general_config.listen_tcp() {
            let tcp_listener = TcpListener::bind(address.clone())
                .await
                .with_context(|| format!("DNS Server failed to bind TCP address {}", address))?;
            self.server
                .register_listener(tcp_listener, Duration::from_secs(5));
        }

        if let Some(address) = self.general_config.listen_udp() {
            let local_addr = self.register_udp_socket(address.clone()).await?;
            self.udp_local_addr = Some(local_addr);
        };

        Ok(())
    }

    #[cfg(test)]
    pub async fn shutdown(&mut self) -> Result<()> {
        self.server.shutdown_gracefully().await?;
        Ok(())
    }

    pub async fn local_origins(&self) -> BTreeSet<LowerName> {
        self.local_zones.read().await.keys().cloned().collect()
    }

    #[cfg(target_os = "linux")]
    pub async fn set_forwarder_from_resolv_conf(
        &self,
        text: &str,
        excluded: std::net::IpAddr,
    ) -> Result<()> {
        let (config, options) = hickory_resolver::system_conf::parse_resolv_conf(text)?;
        let upstreams = config
            .name_servers()
            .iter()
            .filter(|server| server.protocol == hickory_proto::xfer::Protocol::Udp)
            .map(|server| server.socket_addr.ip().to_canonical())
            .filter(|address| *address != excluded.to_canonical())
            .map(|address| NameServerConfigGroup::from_ips_clear(&[address], 53, false));
        self.set_ordered_forwarder(
            upstreams,
            options,
            super::system_config::resolv_conf::has_option(text, "rotate"),
        )
        .await
    }

    #[cfg(target_os = "linux")]
    async fn set_ordered_forwarder(
        &self,
        upstreams: impl IntoIterator<Item = NameServerConfigGroup>,
        options: ResolverOpts,
        rotate: bool,
    ) -> Result<()> {
        let upstreams = upstreams
            .into_iter()
            .map(|name_servers| {
                ForwardAuthority::builder_with_config(
                    ForwardConfig {
                        name_servers,
                        options: Some(options.clone()),
                    },
                    TokioConnectionProvider::default(),
                )
                .build()
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            !upstreams.is_empty(),
            "No original DNS upstream remains after excluding Magic DNS"
        );
        let authority = ResolvConfForwarder {
            lookup_budget: super::system_config::resolv_conf::forwarding_timeouts(
                options.timeout,
                upstreams.len(),
            )
            .map(|(upstream_timeout, _)| upstream_timeout),
            upstreams,
            rotation: rotate.then(std::sync::atomic::AtomicUsize::default),
        };
        self.catalog
            .write()
            .await
            .upsert(authority.origin().clone(), vec![Arc::new(authority)]);
        Ok(())
    }

    /// Publishes a complete batch under the same Catalog write lock used by
    /// authority selection. Keep the local CNAME lookup index in the same batch.
    pub async fn replace_zones(
        &self,
        replacements: BTreeMap<LowerName, Arc<InMemoryAuthority>>,
        removals: BTreeSet<LowerName>,
    ) {
        let mut catalog = self.catalog.write().await;
        let mut local_zones = self.local_zones.write().await;
        for name in removals {
            catalog.remove(&name);
            local_zones.remove(&name);
        }
        for (name, authority) in replacements {
            local_zones.insert(name.clone(), authority.clone());
            catalog.upsert(
                name,
                vec![Arc::new(LocalAuthority {
                    inner: authority,
                    zones: self.local_zones.clone(),
                })],
            );
        }
    }

    pub(super) async fn select_authority(&self, request: &Request) -> SelectedAuthority {
        select_authority(&self.catalog, request).await
    }

    #[cfg(test)]
    pub async fn read_catalog(&self) -> RwLockReadGuard<'_, Catalog> {
        self.catalog.read().await
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::instance::dns_server::config::{
        GeneralConfigBuilder, RecordBuilder, RecordType, RunConfigBuilder,
    };
    use anyhow::Result;
    use hickory_client::client::{Client, ClientHandle};
    use hickory_proto::rr;
    use hickory_proto::runtime::TokioRuntimeProvider;
    use hickory_proto::udp::UdpClientStream;
    use maplit::hashmap;
    use std::time::Duration;

    #[tokio::test]
    async fn it_works() -> Result<()> {
        let mut server = Server::new(
            RunConfigBuilder::default()
                .general(GeneralConfigBuilder::default().build()?)
                .build()?,
        );
        server.run().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn can_resolve_records() -> Result<()> {
        let configured_record = RecordBuilder::default()
            .rr_type(RecordType::A)
            .name("www.et.internal.".to_string())
            .value("123.123.123.123".to_string())
            .ttl(Duration::from_secs(60))
            .build()?;
        let configured_record2 = RecordBuilder::default()
            .rr_type(RecordType::A)
            .name("中文.et.internal.".to_string())
            .value("123.123.123.123".to_string())
            .ttl(Duration::from_secs(60))
            .build()?;
        let soa_record = RecordBuilder::default()
            .rr_type(RecordType::SOA)
            .name("et.internal.".to_string())
            .value(
                "ns.et.internal. hostmaster.et.internal. 2023101001 7200 3600 1209600 86400"
                    .to_string(),
            )
            .ttl(Duration::from_secs(60))
            .build()?;
        let config = RunConfigBuilder::default()
            .general(
                GeneralConfigBuilder::default()
                    .listen_udp("127.0.0.1:0")
                    .build()?,
            )
            .zones(hashmap! {
                "et.internal.".to_string() => vec![configured_record.clone(), soa_record.clone(), configured_record2.clone()],
            })
            .build()?;

        let mut server = Server::new(config);
        server.run().await?;

        let local_addr = server.udp_local_addr().unwrap();
        let stream = UdpClientStream::builder(local_addr, TokioRuntimeProvider::default()).build();
        let (mut client, background) = Client::connect(stream).await?;
        let background_task = tokio::spawn(background);
        let response = client
            .query(
                rr::Name::from_str("www.et.internal")?,
                rr::DNSClass::IN,
                rr::RecordType::A,
            )
            .await?;
        drop(background_task);

        println!("Response: {:?}", response);

        assert_eq!(response.answers().len(), 1);
        let expected_record: rr::Record = configured_record.try_into()?;
        assert_eq!(response.answers().first().unwrap(), &expected_record);

        server.shutdown().await?;
        Ok(())
    }

    pub(in crate::instance::dns_server) async fn forwarding_server(
        upstream: SocketAddr,
    ) -> Result<Server> {
        use hickory_proto::xfer::Protocol;
        use hickory_resolver::config::NameServerConfig;

        let config = RunConfigBuilder::default()
            .general(
                GeneralConfigBuilder::default()
                    .listen_udp("127.0.0.1:0")
                    .build()?,
            )
            .build()?;
        let server = Server::new(config);
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_secs(10);
        options.attempts = 1;
        let forwarder = ForwardAuthority::builder_with_config(
            ForwardConfig {
                name_servers: vec![NameServerConfig::new(upstream, Protocol::Udp)].into(),
                options: Some(options),
            },
            TokioConnectionProvider::default(),
        )
        .build()
        .map_err(anyhow::Error::msg)?;
        server
            .catalog
            .write()
            .await
            .upsert(".".parse()?, vec![Arc::new(forwarder)]);
        Ok(server)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn resolv_conf_forwarding_preserves_order_and_rotates_only_when_requested() -> Result<()>
    {
        use hickory_proto::{
            op::{Message, MessageType, ResponseCode},
            rr::{
                RData, Record,
                rdata::{A, NS, SOA},
            },
            xfer::Protocol,
        };
        use hickory_resolver::config::NameServerConfig;

        async fn receive(socket: &UdpSocket) -> Result<(Message, SocketAddr)> {
            let mut packet = [0; 4096];
            let (length, source) =
                tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut packet))
                    .await??;
            Ok((Message::from_vec(&packet[..length])?, source))
        }

        async fn answer(
            socket: &UdpSocket,
            mut message: Message,
            source: SocketAddr,
            code: ResponseCode,
            records: Vec<RData>,
        ) -> Result<()> {
            message
                .set_message_type(MessageType::Response)
                .set_response_code(code);
            for data in records {
                let record = Record::from_rdata(message.queries()[0].name().clone(), 60, data);
                if matches!(
                    record.record_type(),
                    rr::RecordType::NS | rr::RecordType::SOA
                ) {
                    message.add_name_server(record);
                } else {
                    message.add_answer(record);
                }
            }
            socket.send_to(&message.to_vec()?, source).await?;
            Ok(())
        }

        for rotate in [false, true] {
            let sockets = [
                UdpSocket::bind("127.0.0.1:0").await?,
                UdpSocket::bind("127.0.0.1:0").await?,
            ];
            let upstreams = sockets
                .iter()
                .map(|socket| {
                    Ok(NameServerConfigGroup::from(vec![NameServerConfig::new(
                        socket.local_addr()?,
                        Protocol::Udp,
                    )]))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut server = Server::new(
                RunConfigBuilder::default()
                    .general(
                        GeneralConfigBuilder::default()
                            .listen_udp("127.0.0.1:0")
                            .build()?,
                    )
                    .defer_system_forwarder(true)
                    .build()?,
            );
            let (_, options) = hickory_resolver::system_conf::parse_resolv_conf(
                "nameserver 192.0.2.53\noptions timeout:2 attempts:1\n",
            )?;
            server
                .set_ordered_forwarder(upstreams, options, rotate)
                .await?;
            server.run().await?;
            let client_socket = UdpSocket::bind("127.0.0.1:0").await?;
            let address = RData::A(A::new(192, 0, 2, 8));
            let referral = RData::NS(NS("ns.internal.test.".parse()?));
            let soa = RData::SOA(SOA::new(
                "ns.internal.test.".parse()?,
                "hostmaster.internal.test.".parse()?,
                1,
                60,
                60,
                60,
                60,
            ));
            let positive = Some((ResponseCode::NoError, vec![address]));
            let servfail = Some((ResponseCode::ServFail, vec![]));
            for (index, (primary_reply, fallback_reply, expected_code, answer_count)) in [
                (positive.clone(), None, ResponseCode::NoError, 1),
                (
                    Some((ResponseCode::NXDomain, vec![])),
                    None,
                    ResponseCode::NXDomain,
                    0,
                ),
                (
                    Some((ResponseCode::NoError, vec![])),
                    None,
                    ResponseCode::NoError,
                    0,
                ),
                (
                    Some((ResponseCode::NoError, vec![referral.clone(), soa])),
                    None,
                    ResponseCode::NoError,
                    0,
                ),
                (
                    Some((ResponseCode::NoError, vec![referral])),
                    positive.clone(),
                    ResponseCode::NoError,
                    1,
                ),
                (servfail.clone(), positive.clone(), ResponseCode::NoError, 1),
                (None, positive, ResponseCode::NoError, 1),
                (
                    servfail,
                    Some((ResponseCode::Refused, vec![])),
                    ResponseCode::ServFail,
                    0,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let primary_index = if rotate { index % sockets.len() } else { 0 };
                let primary = &sockets[primary_index];
                let fallback = &sockets[1 - primary_index];
                let mut request = Message::new();
                request
                    .set_recursion_desired(true)
                    .add_query(hickory_proto::op::Query::query(
                        format!("query-{index}.internal.test.").parse()?,
                        rr::RecordType::A,
                    ));
                client_socket
                    .send_to(&request.to_vec()?, server.udp_local_addr().unwrap())
                    .await?;
                let (message, source) = receive(primary).await?;
                assert!(
                    tokio::time::timeout(
                        Duration::from_millis(20),
                        fallback.recv_from(&mut [0; 4096]),
                    )
                    .await
                    .is_err()
                );
                if index == 0 {
                    tokio::time::sleep(Duration::from_millis(1100)).await;
                }
                if let Some((code, data)) = primary_reply {
                    answer(primary, message, source, code, data).await?;
                }
                if let Some((code, data)) = fallback_reply {
                    let (message, source) = receive(fallback).await?;
                    answer(fallback, message, source, code, data).await?;
                }
                let (response, _) = receive(&client_socket).await?;
                assert_eq!(response.response_code(), expected_code);
                assert_eq!(response.answers().len(), answer_count);
                assert_eq!(
                    fallback.try_recv_from(&mut [0; 4096]).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
            server.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn slow_forwarding_does_not_block_catalog_publication_or_local_queries() -> Result<()> {
        use hickory_proto::op::{Message, Query, ResponseCode};

        async fn query(address: SocketAddr, name: &str) -> Result<Message> {
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let mut request = Message::new();
            request.set_recursion_desired(true);
            request.add_query(Query::query(name.parse()?, rr::RecordType::A));
            socket.send_to(&request.to_vec()?, address).await?;
            let mut response = [0; 4096];
            let length = socket.recv(&mut response).await?;
            Ok(Message::from_vec(&response[..length])?)
        }

        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        let mut server = forwarding_server(upstream.local_addr()?).await?;
        server.run().await?;
        let address = server.udp_local_addr().unwrap();
        let forwarding = tokio::spawn(query(address, "slow.example.org."));
        let mut packet = [0; 4096];
        let (length, source) =
            tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut packet)).await??;

        tokio::time::timeout(Duration::from_secs(1), async {
            let origin = "local.test.".parse()?;
            let record = RecordBuilder::default()
                .rr_type(RecordType::A)
                .name("svc.local.test.".to_owned())
                .value("192.0.2.8".to_owned())
                .ttl(Duration::from_secs(42))
                .build()?;
            server
                .replace_zones(
                    BTreeMap::from([(
                        origin,
                        Arc::new(build_authority(&"local.test.".parse()?, &[record])?),
                    )]),
                    BTreeSet::new(),
                )
                .await;
            let response = query(address, "svc.local.test.").await?;
            assert_eq!(response.answers().len(), 1);
            assert_eq!(response.answers()[0].ttl(), 42);
            assert!(!forwarding.is_finished());
            anyhow::Ok(())
        })
        .await??;

        let mut response = Message::from_vec(&packet[..length])?;
        response
            .set_message_type(hickory_proto::op::MessageType::Response)
            .set_response_code(ResponseCode::NXDomain);
        upstream.send_to(&response.to_vec()?, source).await?;
        assert_eq!(forwarding.await??.response_code(), ResponseCode::NXDomain);
        server.shutdown().await?;
        Ok(())
    }
}
