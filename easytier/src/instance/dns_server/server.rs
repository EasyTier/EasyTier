use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use cidr::Ipv4Inet;
#[cfg(target_os = "linux")]
use hickory_proto::op::{Header, ResponseCode};
use hickory_proto::op::{MessageType, OpCode};
use hickory_proto::rr;
use hickory_proto::rr::{LowerName, RecordType};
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
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;
#[cfg(test)]
use tokio::sync::RwLockReadGuard;

use crate::common::dns::get_default_resolver_config;

use super::{
    config::{GeneralConfig, Record, RunConfig},
    records::default_soa,
};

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
        use hickory_proto::{ProtoErrorKind, op::ResponseCode};
        use hickory_server::authority::LookupError;

        let start = self.rotation.as_ref().map_or(0, |rotation| {
            rotation.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.upstreams.len()
        });
        let mut last = LookupControlFlow::Skip;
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
                    Err(_) => {
                        last = LookupControlFlow::Continue(Err(LookupError::ResolveError(
                            hickory_proto::ProtoError::from(ProtoErrorKind::Timeout).into(),
                        )));
                        continue;
                    }
                }
            } else {
                lookup.await
            };
            if let LookupControlFlow::Continue(Err(LookupError::ResolveError(error))) = &result
                && !matches!(
                    error.proto().map(hickory_proto::ProtoError::kind),
                    Some(ProtoErrorKind::NoRecordsFound {
                        response_code: ResponseCode::NoError | ResponseCode::NXDomain,
                        ..
                    })
                )
            {
                last = result;
            } else {
                return result;
            }
        }
        last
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
    #[cfg(target_os = "linux")]
    loopback_server: tokio::sync::OnceCell<ServerFuture<CatalogRequestHandler>>,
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
    #[cfg(target_os = "linux")]
    loopback: Option<LoopbackPolicy>,
}

#[cfg(target_os = "linux")]
struct LoopbackPolicy {
    local_ipv4_addresses: Arc<ArcSwap<BTreeSet<Ipv4Inet>>>,
    forwards: Arc<tokio::sync::Semaphore>,
}

#[async_trait::async_trait]
impl RequestHandler for CatalogRequestHandler {
    async fn handle_request<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        #[cfg(target_os = "linux")]
        if let Some(policy) = &self.loopback {
            let selected =
                select_authority(&self.catalog, request, Some(&policy.local_ipv4_addresses)).await;
            let _permit = if selected.forwarding {
                match policy.forwards.try_acquire() {
                    Ok(permit) => Some(permit),
                    Err(_) => {
                        let mut response_handle = response_handle;
                        return response_handle
                            .send_response(super::server_instance::servfail_message(request))
                            .await
                            .unwrap_or_else(|_| {
                                let mut header = Header::response_from_request(request.header());
                                header.set_response_code(ResponseCode::ServFail);
                                header.into()
                            });
                    }
                }
            } else {
                None
            };
            return selected
                .catalog
                .handle_request(request, response_handle)
                .await;
        }
        select_authority(&self.catalog, request, None)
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

async fn select_authority(
    catalog: &RwLock<Catalog>,
    request: &Request,
    local_ipv4_addresses: Option<&ArcSwap<BTreeSet<Ipv4Inet>>>,
) -> SelectedAuthority {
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
    if forwarding
        && let Some(prefixes) = local_ipv4_addresses
        && let Some(name) = local_reverse_query(request, prefixes)
    {
        // Keep configured authorities ahead of this fallback. The SOA at
        // the queried name makes the negative answer specific to PTR.
        let soa = default_soa(&name).expect("IPv4 reverse name fits the SOA names");
        let mut authority = InMemoryAuthority::empty((&name).into(), ZoneType::Primary, false);
        authority.upsert_mut(soa, 0);
        selected.upsert(name, vec![Arc::new(authority)]);
        forwarding = false;
    }
    // Only authority selection needs the shared index. Upstream I/O must not
    // hold its lock or delay publication of a new batch.
    SelectedAuthority {
        catalog: selected,
        forwarding,
    }
}

fn local_reverse_query(
    request: &Request,
    prefixes: &ArcSwap<BTreeSet<Ipv4Inet>>,
) -> Option<LowerName> {
    if request.message_type() != MessageType::Query || request.op_code() != OpCode::Query {
        return None;
    }
    let info = request.request_info().ok()?;
    if info.query.query_type() != RecordType::PTR {
        return None;
    }
    let name = info.query.name().to_string();
    let labels = name.strip_suffix(".in-addr.arpa.")?;
    let [fourth, third, second, first] = labels.parse::<Ipv4Addr>().ok()?.octets();
    let address = Ipv4Addr::new(first, second, third, fourth);
    prefixes
        .load()
        .iter()
        .any(|prefix| prefix.contains(&address))
        .then(|| info.query.name().clone())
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
                        !config
                            .excluded_forward_nameservers()
                            .contains(&x.socket_addr.ip())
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
        let handler = CatalogRequestHandler {
            catalog: catalog.clone(),
            #[cfg(target_os = "linux")]
            loopback: None,
        };
        let server = ServerFuture::new(handler);

        Ok(Self {
            server,
            catalog,
            local_zones,
            general_config: config.general().clone(),
            udp_local_addr: None,
            #[cfg(target_os = "linux")]
            loopback_server: tokio::sync::OnceCell::new(),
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

    #[cfg(target_os = "linux")]
    pub(super) async fn listen_on_loopback(
        &self,
        address: SocketAddr,
        local_ipv4_addresses: Arc<ArcSwap<BTreeSet<Ipv4Inet>>>,
        forwards: Arc<tokio::sync::Semaphore>,
    ) -> Result<()> {
        anyhow::ensure!(address.ip().is_loopback(), "DNS listener requires loopback");
        self.loopback_server
            .get_or_try_init(|| async {
                let tcp = TcpListener::bind(address)
                    .await
                    .with_context(|| format!("Failed to bind system DNS TCP at {address}"))?;
                let udp = UdpSocket::bind(tcp.local_addr()?)
                    .await
                    .with_context(|| format!("Failed to bind system DNS UDP at {address}"))?;

                let mut server = ServerFuture::new(CatalogRequestHandler {
                    catalog: self.catalog.clone(),
                    loopback: Some(LoopbackPolicy {
                        local_ipv4_addresses,
                        forwards,
                    }),
                });
                server.register_listener(tcp, Duration::from_secs(5));
                server.register_socket(udp);
                Ok::<_, anyhow::Error>(server)
            })
            .await?;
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
        use hickory_proto::xfer::Protocol;
        use hickory_resolver::config::NameServerConfigGroup;

        let original = resolv_conf::Config::parse(text.as_bytes())?;
        let (_, options) = hickory_resolver::system_conf::parse_resolv_conf(text)?;
        let upstreams = original
            .nameservers
            .iter()
            .map(std::net::IpAddr::from)
            .filter(|address| *address != excluded)
            .map(|address| {
                let mut name_servers = NameServerConfigGroup::from_ips_clear(&[address], 53, true);
                if original.use_vc {
                    name_servers.retain(|server| server.protocol == Protocol::Tcp);
                }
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
            lookup_budget: (upstreams.len() > 1).then(|| {
                (options.timeout * 9 / 10) / u32::try_from(upstreams.len()).unwrap_or(u32::MAX)
            }),
            upstreams,
            rotation: original
                .rotate
                .then(std::sync::atomic::AtomicUsize::default),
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

    pub(super) async fn select_authority(
        &self,
        request: &Request,
        local_ipv4_addresses: &ArcSwap<BTreeSet<Ipv4Inet>>,
    ) -> SelectedAuthority {
        select_authority(&self.catalog, request, Some(local_ipv4_addresses)).await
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
