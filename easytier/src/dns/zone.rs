use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use crate::common::dns::{RuntimeDnsIoProvider, resolver_config};
use crate::dns::zone_handler::{ArcZoneHandler, FallthroughZoneHandler};
use crate::proto::core_config::{DnsResponseCode, DnsZoneConfigRaw};
use anyhow::anyhow;
use easytier_core::config::dns::{NameServerAddr, ZoneConfig, ZoneConfigParsed};
use easytier_proto::utils::RepeatedMessageModel;
use hickory_net::xfer::Protocol;
use hickory_proto::rr::{LowerName, Name, RecordSet, RrKey};
use hickory_proto::serialize::txt::Parser;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ProtocolConfig};
use hickory_server::store::forwarder::{ForwardConfig, ForwardZoneHandler};
use hickory_server::store::in_memory::InMemoryZoneHandler;
use hickory_server::zone_handler::AxfrPolicy;
use indexmap::IndexMap;

#[derive(Debug, Clone, Default)]
pub struct Zone {
    pub(crate) origin: LowerName,
    records: BTreeMap<RrKey, RecordSet>,
    pub forward: Option<ForwardConfig>,
    fallthrough: HashSet<DnsResponseCode>,
}

impl Zone {
    pub fn system() -> Self {
        let (config, opts) = resolver_config();
        let mut forward = ForwardConfig::default();
        forward.name_servers = config.name_servers().to_vec();
        forward.options = Some(opts);
        Self {
            origin: Name::root().into(),
            forward: Some(forward),
            fallthrough: HashSet::new(),
            ..Default::default()
        }
    }

    /// Drops the forwarders that point at `endpoints`.
    pub(crate) fn without_forwarders_in(mut self, endpoints: &HashSet<NameServerAddr>) -> Self {
        if let Some(forward) = &mut self.forward {
            forward.name_servers.retain_mut(|server| {
                server.connections.retain(|conn| {
                    let protocol = match conn.protocol {
                        ProtocolConfig::Udp => Protocol::Udp,
                        ProtocolConfig::Tcp => Protocol::Tcp,
                        _ => return true,
                    };
                    !endpoints.contains(&NameServerAddr::new(
                        protocol,
                        SocketAddr::new(server.ip, conn.port),
                    ))
                });
                !server.connections.is_empty()
            });
        }
        self
    }

    pub fn create_memory_zone_handler(&self) -> Option<ArcZoneHandler> {
        (!self.records.is_empty()).then(|| {
            let mut memory = InMemoryZoneHandler::<RuntimeDnsIoProvider>::empty(
                self.origin.clone().into(),
                AxfrPolicy::default(),
            );

            memory.records_get_mut().extend(
                self.records
                    .clone()
                    .into_iter()
                    .map(|(k, v)| (k, Arc::new(v))),
            );

            Arc::new(FallthroughZoneHandler::new(
                memory,
                self.fallthrough.clone(),
            )) as _
        })
    }

    pub(crate) fn create_forward_zone_handler(
        &self,
        provider: RuntimeDnsIoProvider,
    ) -> Option<ArcZoneHandler> {
        self.forward.as_ref().and_then(|forward| {
            ForwardZoneHandler::builder_with_config(forward.clone(), provider)
                .with_origin(self.origin.clone().into())
                .build()
                .inspect_err(|error| {
                    tracing::error!(?error, "failed to create forward zone_handler")
                })
                .ok()
                .map(|handler| {
                    Arc::new(FallthroughZoneHandler::new(
                        handler,
                        self.fallthrough.clone(),
                    )) as _
                })
        })
    }
}

impl TryFrom<&DnsZoneConfigRaw> for Zone {
    type Error = anyhow::Error;

    fn try_from(value: &DnsZoneConfigRaw) -> Result<Self, Self::Error> {
        let config = ZoneConfig::try_from(value.clone())?;
        let parsed: &ZoneConfigParsed = &config;

        let (origin, records) = Parser::new(parsed.to_string(), None, None)
            .parse()
            .map_err(|error| anyhow!("failed to parse zone data: {error}"))?;

        let name_servers = parsed
            .forwarders
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .map(|endpoint| {
                let (Some(protocol), Some(addr)) = (endpoint.protocol(), endpoint.socket_addr())
                else {
                    unreachable!("endpoints() resolves the protocol and the port");
                };
                let mut conn = match protocol {
                    Protocol::Udp => ConnectionConfig::udp(),
                    Protocol::Tcp => ConnectionConfig::tcp(),
                    _ => unreachable!("endpoints() only yields UDP and TCP"),
                };
                conn.port = addr.port();
                NameServerConfig::new(addr.ip(), true, vec![conn])
            })
            .collect::<Vec<_>>();
        let forward = (!name_servers.is_empty()).then(|| {
            let mut cfg = ForwardConfig::default();
            cfg.name_servers = name_servers;
            cfg
        });

        Ok(Self {
            origin: origin.into(),
            records,
            forward,
            fallthrough: parsed.fallthrough.iter().copied().collect(),
        })
    }
}

/// The runtime zones: the `RepeatedMessageModel` side of the config's
/// `ZoneConfigGroup`.
pub type ZoneGroup = RepeatedMessageModel<Zone>;

/// The collection operations on [`ZoneGroup`], which cannot be inherent methods
/// because the type lives in `easytier-proto`.
pub(crate) trait ZoneGroupExt: Sized {
    fn into_groups(self) -> IndexMap<LowerName, Self>;
    fn iter_zone_handlers(
        &self,
        provider: RuntimeDnsIoProvider,
    ) -> impl Iterator<Item = ArcZoneHandler>;
}

impl ZoneGroupExt for ZoneGroup {
    /// Buckets the zones by origin, preserving declaration order.
    fn into_groups(self) -> IndexMap<LowerName, Self> {
        self.into_iter().fold(IndexMap::new(), |mut map, zone| {
            map.entry(zone.origin.clone()).or_default().push(zone);
            map
        })
    }

    fn iter_zone_handlers(
        &self,
        provider: RuntimeDnsIoProvider,
    ) -> impl Iterator<Item = ArcZoneHandler> {
        self.iter().flat_map(move |zone| {
            zone.create_memory_zone_handler()
                .into_iter()
                .chain(zone.create_forward_zone_handler(provider.clone()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::RepeatedString;
    use crate::proto::core_config::{
        DnsRecordRaw, DnsRecordType, RepeatedDnsRecordRaw, RepeatedDnsResponseCode,
    };
    use hickory_net::runtime::TokioTime;
    use hickory_net::xfer::Protocol;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType, RrsetRecords};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
    use hickory_server::Server;
    use hickory_server::server::{Request, RequestHandler, Udp};
    use hickory_server::zone_handler::Catalog;
    use maplit::hashset;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
    use tokio::net::UdpSocket;
    use tokio::task::JoinHandle;

    impl Zone {
        pub fn iter_records(&self) -> impl Iterator<Item = &Record> {
            self.records
                .values()
                .filter(|set| !set.is_empty())
                .flat_map(|set| {
                    let RrsetRecords::RecordsOnly(records) = set.records_without_rrsigs() else {
                        unreachable!()
                    };
                    records
                })
        }
    }

    fn new_request(name: &str, rtype: RecordType) -> anyhow::Result<Request> {
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::new(Name::from_ascii(name)?, rtype));

        let mut request = Vec::new();
        let mut encoder = BinEncoder::new(&mut request);
        msg.emit(&mut encoder)?;

        Ok(Request::from_bytes(
            request,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            Protocol::Udp,
        )?)
    }

    fn record(name: &str, r#type: DnsRecordType, ttl: Option<u32>, value: &str) -> DnsRecordRaw {
        DnsRecordRaw {
            name: name.to_owned(),
            r#type: r#type as i32,
            ttl,
            value: Some(value.to_owned()),
        }
    }

    fn zone_data_with_fallthrough(
        origin: &str,
        records: Vec<DnsRecordRaw>,
        forwarders: Vec<&str>,
        fallthrough: HashSet<DnsResponseCode>,
    ) -> DnsZoneConfigRaw {
        DnsZoneConfigRaw {
            origin: Some(origin.to_owned()),
            ttl: Some(60),
            records: Some(RepeatedDnsRecordRaw { items: records }),
            forwarders: Some(RepeatedString {
                items: forwarders.into_iter().map(str::to_owned).collect(),
            }),
            fallthrough: Some(RepeatedDnsResponseCode {
                items: fallthrough.into_iter().map(Into::into).collect(),
            }),
            export: None,
        }
    }

    fn zone_data(
        origin: &str,
        records: Vec<DnsRecordRaw>,
        forwarders: Vec<&str>,
    ) -> DnsZoneConfigRaw {
        zone_data_with_fallthrough(origin, records, forwarders, hashset! {DnsResponseCode::Any})
    }

    fn build_catalog(zones: ZoneGroup) -> Catalog {
        zones
            .into_groups()
            .into_iter()
            .fold(Catalog::new(), |mut catalog, (origin, group)| {
                catalog.upsert(
                    origin,
                    group
                        .iter_zone_handlers(RuntimeDnsIoProvider::default())
                        .collect(),
                );
                catalog
            })
    }

    async fn lookup_message(
        catalog: &Catalog,
        name: &str,
        record_type: RecordType,
    ) -> anyhow::Result<(ResponseCode, Option<Message>)> {
        let request = new_request(name, record_type)?;
        let info = catalog.handle_request::<TokioTime>(&request).await;
        let message = (!info.bytes.is_empty())
            .then(|| Message::from_bytes(&info.bytes))
            .transpose()?;
        Ok((info.header.response_code, message))
    }

    fn has_a_answer(message: &Message, expected: Ipv4Addr) -> bool {
        message
            .answers
            .iter()
            .any(|record| matches!(record.data, RData::A(addr) if *addr == expected))
    }

    fn has_aaaa_answer(message: &Message, expected: Ipv6Addr) -> bool {
        message
            .answers
            .iter()
            .any(|record| matches!(record.data, RData::AAAA(addr) if *addr == expected))
    }

    async fn start_upstream_server() -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
        let upstream = Zone::try_from(&zone_data(
            "upstream.test",
            vec![record(
                "from-forward",
                DnsRecordType::A,
                Some(60),
                "203.0.113.9",
            )],
            vec![],
        ))?;

        let mut catalog = Catalog::new();
        catalog.upsert(
            upstream.origin.clone(),
            vec![upstream.create_memory_zone_handler().unwrap()],
        );

        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;

        let mut server = Server::builder(catalog).build();
        server.register(Udp::new(socket));
        let handle = tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });

        Ok((addr, handle))
    }

    #[test]
    fn zone_try_from_rejects_invalid_record() {
        let data = zone_data(
            "invalid-record.test",
            vec![record("invalid", DnsRecordType::A, None, "not-an-ip")],
            vec![],
        );

        let err = Zone::try_from(&data).expect_err("invalid record should fail");
        assert!(err.to_string().contains("failed to parse zone data"));
    }

    #[test]
    fn zone_try_from_rejects_invalid_forwarder_protocol() {
        let data = zone_data("invalid-forwarder.test", vec![], vec!["http://1.1.1.1:53"]);

        let err = Zone::try_from(&data).expect_err("unsupported forwarder should fail");
        assert!(err.to_string().contains("unsupported") || err.to_string().contains("protocol"));
    }

    #[test]
    fn empty_zone_creates_no_zone_handler() -> anyhow::Result<()> {
        let zone = Zone::try_from(&zone_data("empty.test", vec![], vec![]))?;

        assert!(zone.create_memory_zone_handler().is_none());
        assert!(
            zone.create_forward_zone_handler(RuntimeDnsIoProvider::default())
                .is_none()
        );

        Ok(())
    }

    #[test]
    fn zone_try_from_parses_records_and_forwarders() -> anyhow::Result<()> {
        let zone = Zone::try_from(&zone_data(
            "roundtrip.test",
            vec![
                record("www", DnsRecordType::A, Some(0), "123.123.123.123"),
                record("app", DnsRecordType::Cname, None, "www"),
            ],
            vec!["udp://1.1.1.1:53", "tcp://8.8.8.8:53"],
        ))?;

        assert_eq!(zone.origin.to_string(), "roundtrip.test.");
        assert_eq!(zone.iter_records().count(), 2);
        assert_eq!(zone.forward.as_ref().unwrap().name_servers.len(), 2);

        Ok(())
    }

    async fn serve(zone: Zone) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
        let mut catalog = Catalog::new();
        catalog.upsert(
            zone.origin.clone(),
            vec![zone.create_memory_zone_handler().unwrap()],
        );

        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;

        let mut server = Server::builder(catalog).build();
        server.register(Udp::new(socket));
        let handle = tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });

        Ok((addr, handle))
    }

    #[test]
    fn zone_group_into_groups_merges_same_origin() -> anyhow::Result<()> {
        let zones: ZoneGroup = vec![
            Zone::try_from(&zone_data(
                "same.test",
                vec![record("@", DnsRecordType::A, None, "10.0.0.1")],
                vec![],
            ))?,
            Zone::try_from(&zone_data(
                "other.test",
                vec![record("@", DnsRecordType::A, None, "10.0.0.2")],
                vec![],
            ))?,
            Zone::try_from(&zone_data("same.test", vec![], vec!["udp://1.1.1.1:53"]))?,
        ]
        .into();

        let groups = zones.into_groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(
            groups
                .get(&"same.test.".parse::<LowerName>()?)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            groups
                .get(&"other.test.".parse::<LowerName>()?)
                .unwrap()
                .len(),
            1
        );

        Ok(())
    }

    #[test]
    fn zone_group_iter_zone_handlers_returns_memory_and_forward() -> anyhow::Result<()> {
        let zones: ZoneGroup = vec![Zone::try_from(&zone_data(
            "zone-handler.test",
            vec![record("@", DnsRecordType::A, None, "10.0.0.10")],
            vec!["udp://1.1.1.1:53"],
        ))?]
        .into();

        let handlers = zones
            .iter_zone_handlers(RuntimeDnsIoProvider::default())
            .collect::<Vec<_>>();
        assert_eq!(handlers.len(), 2);

        Ok(())
    }

    #[test]
    fn zone_system_builds_root_forwarder() {
        let zone = Zone::system();
        assert_eq!(zone.origin.to_string(), ".");
        assert!(zone.forward.is_some());
        assert!(
            zone.create_forward_zone_handler(RuntimeDnsIoProvider::default())
                .is_some()
        );
    }

    #[tokio::test]
    async fn catalog_lookup_returns_a_record_from_memory_zone_handler() -> anyhow::Result<()> {
        let zones: ZoneGroup = vec![Zone::try_from(&zone_data(
            "memory.test",
            vec![record("@", DnsRecordType::A, None, "10.20.30.40")],
            vec![],
        ))?]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, message) = lookup_message(&catalog, "memory.test.", RecordType::A).await?;
        assert_eq!(rcode, ResponseCode::NoError);
        let message = message.expect("response should exist");
        assert!(has_a_answer(&message, Ipv4Addr::new(10, 20, 30, 40)));

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_returns_refused_when_zone_is_missing() -> anyhow::Result<()> {
        let zones: ZoneGroup = vec![Zone::try_from(&zone_data(
            "present.test",
            vec![record("@", DnsRecordType::A, None, "10.20.30.41")],
            vec![],
        ))?]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, _message) = lookup_message(&catalog, "absent.test.", RecordType::A).await?;
        assert_eq!(rcode, ResponseCode::Refused);

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_forwards_on_nameexists() -> anyhow::Result<()> {
        let (upstream_addr, upstream_handle) = serve(Zone::try_from(&zone_data(
            "forward-nameexists.test",
            vec![record("host", DnsRecordType::Aaaa, Some(60), "2001:db8::1")],
            vec![],
        ))?)
        .await?;

        let zones: ZoneGroup = vec![Zone::try_from(&zone_data(
            "forward-nameexists.test",
            vec![record("host", DnsRecordType::A, None, "10.20.30.40")],
            vec![&format!("udp://{}", upstream_addr)],
        ))?]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, message) =
            lookup_message(&catalog, "host.forward-nameexists.test.", RecordType::AAAA).await?;
        assert_eq!(rcode, ResponseCode::NoError);

        let message = message.expect("response should exist");
        assert!(has_aaaa_answer(&message, "2001:db8::1".parse()?));

        upstream_handle.abort();
        let _ = upstream_handle.await;

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_forwards_on_nxdomain() -> anyhow::Result<()> {
        let (upstream_addr, upstream_handle) = serve(Zone::try_from(&zone_data(
            "forward-nxdomain.test",
            vec![record(
                "missing",
                DnsRecordType::A,
                Some(60),
                "203.0.113.55",
            )],
            vec![],
        ))?)
        .await?;

        let zones: ZoneGroup = vec![Zone::try_from(&zone_data(
            "forward-nxdomain.test",
            vec![record("present", DnsRecordType::A, None, "10.20.30.41")],
            vec![&format!("udp://{}", upstream_addr)],
        ))?]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, message) =
            lookup_message(&catalog, "missing.forward-nxdomain.test.", RecordType::A).await?;
        assert_eq!(rcode, ResponseCode::NoError);

        let message = message.expect("response should exist");
        assert!(has_a_answer(&message, Ipv4Addr::new(203, 0, 113, 55)));

        upstream_handle.abort();
        let _ = upstream_handle.await;

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_falls_back_to_later_zone_handler_with_same_origin() -> anyhow::Result<()>
    {
        let zones: ZoneGroup = vec![
            Zone::try_from(&zone_data(
                "fallback.test",
                vec![record("first", DnsRecordType::A, None, "10.20.30.1")],
                vec![],
            ))?,
            Zone::try_from(&zone_data(
                "fallback.test",
                vec![record("target", DnsRecordType::A, None, "10.20.30.2")],
                vec![],
            ))?,
        ]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, message) =
            lookup_message(&catalog, "target.fallback.test.", RecordType::A).await?;
        assert_eq!(rcode, ResponseCode::NoError);
        assert!(has_a_answer(
            &message.expect("response should exist"),
            Ipv4Addr::new(10, 20, 30, 2)
        ));

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_does_not_fall_back_when_fallthrough_disabled() -> anyhow::Result<()> {
        let zones: ZoneGroup = vec![
            Zone::try_from(&zone_data_with_fallthrough(
                "fallback-disabled.test",
                vec![record("first", DnsRecordType::A, None, "10.20.31.1")],
                vec![],
                hashset! {},
            ))?,
            Zone::try_from(&zone_data_with_fallthrough(
                "fallback-disabled.test",
                vec![record("target", DnsRecordType::A, None, "10.20.31.2")],
                vec![],
                hashset! {},
            ))?,
        ]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, message) =
            lookup_message(&catalog, "target.fallback-disabled.test.", RecordType::A).await?;

        assert_ne!(rcode, ResponseCode::NoError);
        if let Some(message) = message.as_ref() {
            assert!(!has_a_answer(message, Ipv4Addr::new(10, 20, 31, 2)));
        }

        Ok(())
    }

    #[tokio::test]
    async fn catalog_forward_only_zone_queries_upstream() -> anyhow::Result<()> {
        let (upstream_addr, upstream_handle) = start_upstream_server().await?;

        let forward_zone = Zone::try_from(&zone_data(
            "upstream.test",
            vec![],
            vec![&format!("udp://{}", upstream_addr)],
        ))?;
        let catalog = build_catalog(vec![forward_zone].into());

        let (rcode, message) =
            lookup_message(&catalog, "from-forward.upstream.test.", RecordType::A).await?;
        assert_eq!(rcode, ResponseCode::NoError);
        assert!(has_a_answer(
            &message.expect("response should exist"),
            Ipv4Addr::new(203, 0, 113, 9)
        ));

        upstream_handle.abort();
        let _ = upstream_handle.await;

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_forwards_aaaa() -> anyhow::Result<()> {
        let upstream = Zone::try_from(&zone_data(
            "forward-aaaa.test",
            vec![record("host", DnsRecordType::Aaaa, Some(60), "2001:db8::1")],
            vec![],
        ))?;

        let mut upstream_catalog = Catalog::new();
        upstream_catalog.upsert(
            upstream.origin.clone(),
            vec![upstream.create_memory_zone_handler().unwrap()],
        );

        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream_addr = socket.local_addr()?;

        let mut server = Server::builder(upstream_catalog).build();
        server.register(Udp::new(socket));
        let upstream_handle = tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });

        let zones: ZoneGroup = vec![Zone::try_from(&zone_data(
            "forward-aaaa.test",
            vec![],
            vec![&format!("udp://{}", upstream_addr)],
        ))?]
        .into();
        let catalog = build_catalog(zones);

        let (rcode, message) =
            lookup_message(&catalog, "host.forward-aaaa.test.", RecordType::AAAA).await?;
        assert_eq!(rcode, ResponseCode::NoError);

        let message = message.expect("response should exist");
        assert!(has_aaaa_answer(&message, "2001:db8::1".parse()?));

        upstream_handle.abort();
        let _ = upstream_handle.await;

        Ok(())
    }
}
