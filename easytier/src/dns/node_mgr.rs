use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Error;
use easytier_core::socket::SocketContext;
use hickory_proto::rr::{LowerName, Name};
use hickory_server::zone_handler::Catalog;
use indexmap::IndexSet;
use moka::future::Cache;
use moka::notification::RemovalCause;
use uuid::Uuid;

use crate::common::dns::RuntimeDnsIoProvider;
use crate::dns::DNS_NODE_TTI;
use crate::dns::zone::{Zone, ZoneGroup, ZoneGroupExt as _};
use crate::proto::dns::{DnsNodeMgrRpc, DnsSnapshot, HeartbeatRequest, HeartbeatResponse};
use crate::proto::rpc_types;
use crate::proto::rpc_types::controller::BaseController;
use crate::utils::dirty::DirtyFlag;
use easytier_core::config::dns::NameServerAddr;
use easytier_proto::CollectionExt as _;
use easytier_proto::utils::TransientDigest;

#[derive(Debug, Clone, Default)]
struct DnsNodeInfo {
    digest: [u8; 32],
    zones: ZoneGroup,
    addresses: HashSet<NameServerAddr>,
    listeners: HashSet<NameServerAddr>,
}

impl TryFrom<&DnsSnapshot> for DnsNodeInfo {
    type Error = Error;

    fn try_from(value: &DnsSnapshot) -> Result<Self, Self::Error> {
        Ok(Self {
            digest: value.digest(),
            zones: value
                .zones
                .iter()
                .flat_map(|zones| &zones.items)
                .try_convert()?,
            addresses: value
                .addresses
                .iter()
                .flat_map(|urls| &urls.items)
                .try_convert()?,
            listeners: value
                .listeners
                .iter()
                .flat_map(|urls| &urls.items)
                .try_convert()?,
        })
    }
}

#[derive(Debug, Default)]
pub struct DnsNodeMgrDirtyFlags {
    pub catalog: DirtyFlag,
    pub addresses: DirtyFlag,
    pub listeners: DirtyFlag,
}

#[derive(Debug)]
pub struct DnsNodeMgr {
    nodes: Cache<Uuid, DnsNodeInfo>,
    socket_context: SocketContext,
    pub dirty: Arc<DnsNodeMgrDirtyFlags>,
}

impl DnsNodeMgr {
    pub fn with_socket_context(socket_context: SocketContext) -> Self {
        let dirty = Arc::new(DnsNodeMgrDirtyFlags::default());
        // A node that stops heartbeating takes its zones, addresses and
        // listeners with it.
        let nodes = Cache::builder()
            .time_to_idle(DNS_NODE_TTI)
            .eviction_listener({
                let dirty = dirty.clone();
                move |_, _, cause: RemovalCause| {
                    if cause.was_evicted() {
                        dirty.catalog.mark();
                        dirty.addresses.mark();
                        dirty.listeners.mark();
                    }
                }
            })
            .build();
        Self {
            nodes,
            socket_context,
            dirty,
        }
    }

    pub fn catalog(&self) -> Catalog {
        let endpoints = self.endpoints();
        let provider = RuntimeDnsIoProvider::from_socket_context(&self.socket_context);
        let mut system = Zone::system();
        system.retain_forwarders(|endpoint| !endpoints.contains(endpoint));
        let system = system.create_forward_zone_handler(provider.clone());

        let mut groups = self.collect_zones(&endpoints).into_groups();
        // The root zone falls back to the system resolver even when no node
        // configures it.
        groups.entry(LowerName::from(Name::root())).or_default();

        tracing::trace!("building catalog with zones: {:?}", groups);

        groups
            .into_iter()
            .fold(Catalog::new(), |mut catalog, (origin, zones)| {
                catalog.upsert(
                    origin,
                    zones
                        .iter_zone_handlers(provider.clone())
                        .chain(system.iter().cloned())
                        .collect(),
                );
                catalog
            })
    }

    /// The endpoints the magic DNS servers on this host answer on. Forwarding
    /// to one of them would loop back here.
    fn endpoints(&self) -> HashSet<NameServerAddr> {
        self.nodes
            .iter()
            .flat_map(|(_, info)| info.addresses.into_iter().chain(info.listeners))
            .flat_map(|addr| addr.endpoints())
            .collect()
    }

    fn collect_zones(&self, endpoints: &HashSet<NameServerAddr>) -> ZoneGroup {
        self.nodes
            .iter()
            .flat_map(|(_, info)| info.zones)
            .map(|mut zone| {
                zone.retain_forwarders(|endpoint| !endpoints.contains(endpoint));
                zone
            })
            .collect()
    }

    /// Iterates the endpoints claimed by local nodes, deduplicated.
    fn iter_claimed(
        &self,
        claimed: fn(&DnsNodeInfo) -> &HashSet<NameServerAddr>,
    ) -> impl Iterator<Item = NameServerAddr> + use<'_> {
        let mut set = IndexSet::new();
        for (_, info) in self.nodes.iter() {
            set.extend(claimed(&info).iter().copied());
        }
        set.into_iter()
    }

    pub fn iter_addresses(&self) -> impl Iterator<Item = NameServerAddr> + use<'_> {
        self.iter_claimed(|info| &info.addresses)
    }

    pub fn iter_listeners(&self) -> impl Iterator<Item = NameServerAddr> + use<'_> {
        self.iter_claimed(|info| &info.listeners)
    }

    #[cfg(all(feature = "tun", not(mobile)))]
    pub fn iter_origins(&self) -> impl Iterator<Item = hickory_proto::rr::LowerName> + use<'_> {
        let mut set = IndexSet::new();
        for (_, info) in self.nodes.iter() {
            for zone in &info.zones {
                if !zone.origin.is_root() {
                    set.insert(zone.origin.clone());
                }
            }
        }
        set.into_iter()
    }
}

#[async_trait::async_trait]
impl DnsNodeMgrRpc for DnsNodeMgr {
    type Controller = BaseController;

    async fn heartbeat(
        &self,
        _: BaseController,
        input: HeartbeatRequest,
    ) -> rpc_types::error::Result<HeartbeatResponse> {
        let id = input
            .id
            .ok_or_else(|| anyhow::anyhow!("missing id in heartbeat request: {:?}", input))?
            .into();
        // Expiry is lazy: evict idle nodes now so their eviction is noticed.
        // The elected node's own heartbeats keep this running.
        self.nodes.run_pending_tasks().await;

        let resync = if let Some(snapshot) = input.snapshot.as_ref() {
            let new = DnsNodeInfo::try_from(snapshot)?;
            let old = self.nodes.get(&id).await.unwrap_or_default();
            if new.digest != old.digest {
                self.dirty.catalog.mark();
                if new.addresses != old.addresses {
                    self.dirty.addresses.mark();
                }
                if new.listeners != old.listeners {
                    self.dirty.listeners.mark();
                }

                self.nodes.insert(id, new).await;
            }
            false
        } else {
            self.nodes
                .get(&id)
                .await
                .is_none_or(|info| input.digest != info.digest)
        };

        Ok(HeartbeatResponse { resync })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::{RepeatedString, RepeatedUrl, Url};
    use crate::proto::core_config::{
        DnsRecordRaw, DnsRecordType, DnsResponseCode, DnsZoneConfigRaw, RepeatedDnsRecordRaw,
        RepeatedDnsResponseCode, RepeatedDnsZoneConfigRaw,
    };
    use hickory_net::runtime::TokioTime;
    use hickory_net::xfer::Protocol;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
    use hickory_resolver::config::ProtocolConfig;
    use hickory_server::server::{Request, RequestHandler};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::str::FromStr;
    use tokio::time::{Duration, sleep};

    fn valid_zone_data(origin: &str, ip: &str, forwarders: Vec<&str>) -> DnsZoneConfigRaw {
        DnsZoneConfigRaw {
            origin: Some(origin.to_owned()),
            ttl: Some(60),
            records: Some(RepeatedDnsRecordRaw {
                items: vec![DnsRecordRaw {
                    name: "@".to_owned(),
                    r#type: DnsRecordType::A as i32,
                    ttl: None,
                    value: Some(ip.to_owned()),
                }],
            }),
            forwarders: Some(RepeatedString {
                items: forwarders.into_iter().map(str::to_owned).collect(),
            }),
            fallthrough: Some(RepeatedDnsResponseCode {
                items: vec![DnsResponseCode::Any as i32],
            }),
            export: None,
        }
    }

    fn snapshot_with(
        zones: Vec<DnsZoneConfigRaw>,
        addresses: Vec<&str>,
        listeners: Vec<&str>,
    ) -> DnsSnapshot {
        DnsSnapshot {
            zones: Some(RepeatedDnsZoneConfigRaw { items: zones }),
            addresses: Some(RepeatedUrl {
                items: addresses
                    .into_iter()
                    .map(|a| Url::from_str(a).unwrap())
                    .collect(),
            }),
            listeners: Some(RepeatedUrl {
                items: listeners
                    .into_iter()
                    .map(|l| Url::from_str(l).unwrap())
                    .collect(),
            }),
        }
    }

    fn heartbeat_with_snapshot(id: Uuid, snapshot: DnsSnapshot) -> HeartbeatRequest {
        let mut hb = HeartbeatRequest {
            id: Some(id.into()),
            ..Default::default()
        };
        hb.update(snapshot);
        hb
    }

    fn heartbeat_digest_only(id: Uuid, digest: Vec<u8>) -> HeartbeatRequest {
        HeartbeatRequest {
            id: Some(id.into()),
            digest,
            snapshot: None,
        }
    }

    async fn send_heartbeat(mgr: &DnsNodeMgr, req: HeartbeatRequest) -> HeartbeatResponse {
        mgr.heartbeat(BaseController::default(), req).await.unwrap()
    }

    fn ns(raw: &str) -> NameServerAddr {
        raw.parse().unwrap()
    }

    fn reset_dirty(mgr: &DnsNodeMgr) {
        mgr.dirty.catalog.reset();
        mgr.dirty.addresses.reset();
        mgr.dirty.listeners.reset();
    }

    fn new_request(name: &str, rtype: RecordType) -> anyhow::Result<Request> {
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::new(Name::from_ascii(name)?, rtype));

        let mut bytes = Vec::new();
        msg.emit(&mut BinEncoder::new(&mut bytes))?;

        Ok(Request::from_bytes(
            bytes,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            Protocol::Udp,
        )?)
    }

    async fn lookup_a_record(mgr: &DnsNodeMgr, name: &str) -> anyhow::Result<Message> {
        let request = new_request(name, RecordType::A)?;
        let info = mgr.catalog().handle_request::<TokioTime>(&request).await;
        assert_eq!(info.header.response_code, ResponseCode::NoError, "{name}");
        Message::from_bytes(&info.bytes).map_err(Into::into)
    }

    fn has_a_answer(message: &Message, expected: Ipv4Addr) -> bool {
        message
            .answers
            .iter()
            .any(|record| matches!(record.data, RData::A(addr) if *addr == expected))
    }

    fn forwarders_of(zone: &Zone) -> HashSet<NameServerAddr> {
        zone.forward
            .iter()
            .flat_map(|forward| &forward.name_servers)
            .flat_map(|server| {
                server.connections.iter().filter_map(move |conn| {
                    let protocol = match conn.protocol {
                        ProtocolConfig::Udp => Protocol::Udp,
                        ProtocolConfig::Tcp => Protocol::Tcp,
                        _ => return None,
                    };
                    Some(NameServerAddr::new(
                        protocol,
                        SocketAddr::new(server.ip, conn.port),
                    ))
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn catalog_lookup_returns_record_after_snapshot_heartbeat() -> anyhow::Result<()> {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let snapshot = snapshot_with(
            vec![valid_zone_data("catalog.test", "10.20.30.40", vec![])],
            vec![],
            vec![],
        );
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(Uuid::new_v4(), snapshot)).await;

        let message = lookup_a_record(&mgr, "catalog.test.").await?;
        assert!(has_a_answer(&message, Ipv4Addr::new(10, 20, 30, 40)));

        Ok(())
    }

    #[tokio::test]
    async fn catalog_lookup_aggregates_records_from_multiple_nodes() -> anyhow::Result<()> {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());

        let snap_a = snapshot_with(
            vec![valid_zone_data("node-a.test", "10.11.12.13", vec![])],
            vec!["udp://10.0.1.1:53"],
            vec![],
        );
        let snap_b = snapshot_with(
            vec![valid_zone_data("node-b.test", "10.21.22.23", vec![])],
            vec!["udp://10.0.2.1:53"],
            vec![],
        );

        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(Uuid::new_v4(), snap_a)).await;
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(Uuid::new_v4(), snap_b)).await;

        let message_a = lookup_a_record(&mgr, "node-a.test.").await?;
        let message_b = lookup_a_record(&mgr, "node-b.test.").await?;

        assert!(has_a_answer(&message_a, Ipv4Addr::new(10, 11, 12, 13)));
        assert!(has_a_answer(&message_b, Ipv4Addr::new(10, 21, 22, 23)));

        Ok(())
    }

    #[tokio::test]
    async fn heartbeat_digest_only_resync_behavior() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let id = Uuid::new_v4();

        let first = send_heartbeat(&mgr, heartbeat_digest_only(id, vec![1, 2, 3])).await;
        assert!(first.resync);

        let snapshot = snapshot_with(
            vec![valid_zone_data("resync.test", "10.0.0.10", vec![])],
            vec!["udp://10.0.0.1:53"],
            vec!["udp://10.0.0.2:53"],
        );
        let digest = snapshot.digest();
        let full = send_heartbeat(&mgr, heartbeat_with_snapshot(id, snapshot)).await;
        assert!(!full.resync);

        let same = send_heartbeat(&mgr, heartbeat_digest_only(id, digest.into())).await;
        assert!(!same.resync);

        let different = send_heartbeat(&mgr, heartbeat_digest_only(id, vec![9, 9, 9])).await;
        assert!(different.resync);
    }

    #[tokio::test]
    async fn heartbeat_with_snapshot_marks_dirty_flags_by_field_changes() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let id = Uuid::new_v4();

        reset_dirty(&mgr);

        let first = snapshot_with(
            vec![valid_zone_data("dirty.test", "10.0.0.1", vec![])],
            vec!["udp://10.10.10.1:53"],
            vec!["udp://10.10.10.2:53"],
        );
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(id, first)).await;
        assert!(mgr.dirty.catalog.peek());
        assert!(mgr.dirty.addresses.peek());
        assert!(mgr.dirty.listeners.peek());

        reset_dirty(&mgr);

        let record_changed = snapshot_with(
            vec![valid_zone_data("dirty.test", "10.0.0.2", vec![])],
            vec!["udp://10.10.10.1:53"],
            vec!["udp://10.10.10.2:53"],
        );
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(id, record_changed)).await;
        assert!(mgr.dirty.catalog.peek());
        assert!(!mgr.dirty.addresses.peek());
        assert!(!mgr.dirty.listeners.peek());

        reset_dirty(&mgr);

        let addr_listener_changed = snapshot_with(
            vec![valid_zone_data("dirty.test", "10.0.0.2", vec![])],
            vec!["udp://10.10.10.10:53"],
            vec!["udp://10.10.10.20:53"],
        );
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(id, addr_listener_changed)).await;
        assert!(mgr.dirty.catalog.peek());
        assert!(mgr.dirty.addresses.peek());
        assert!(mgr.dirty.listeners.peek());
    }

    #[tokio::test]
    async fn heartbeat_with_same_snapshot_digest_is_noop_for_dirty() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let id = Uuid::new_v4();

        let snapshot = snapshot_with(
            vec![valid_zone_data("stable.test", "10.30.40.50", vec![])],
            vec!["udp://10.3.0.1:53"],
            vec!["udp://10.3.0.2:53"],
        );
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(id, snapshot.clone())).await;

        reset_dirty(&mgr);

        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(id, snapshot)).await;
        assert!(!mgr.dirty.catalog.peek());
        assert!(!mgr.dirty.addresses.peek());
        assert!(!mgr.dirty.listeners.peek());
    }

    #[tokio::test]
    async fn heartbeat_missing_id_returns_error() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let err =
            DnsNodeMgrRpc::heartbeat(&mgr, BaseController::default(), HeartbeatRequest::default())
                .await
                .expect_err("missing id should error");
        assert!(err.to_string().contains("missing id"));
    }

    #[tokio::test]
    async fn iter_addresses_and_listeners_deduplicate_across_multiple_nodes() -> anyhow::Result<()>
    {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let zone_a = Zone::try_from(&valid_zone_data("iter-a.test", "10.1.1.1", vec![]))?;
        let zone_b = Zone::try_from(&valid_zone_data("iter-b.test", "10.1.1.2", vec![]))?;

        mgr.nodes
            .insert(
                Uuid::new_v4(),
                DnsNodeInfo {
                    digest: [1; 32],
                    zones: vec![zone_a].into(),
                    addresses: [ns("udp://10.100.0.1:53"), ns("udp://10.100.0.2:53")]
                        .into_iter()
                        .collect(),
                    listeners: [ns("udp://10.200.0.1:53")].into_iter().collect(),
                },
            )
            .await;
        mgr.nodes
            .insert(
                Uuid::new_v4(),
                DnsNodeInfo {
                    digest: [2; 32],
                    zones: vec![zone_b].into(),
                    addresses: [ns("udp://10.100.0.2:53"), ns("udp://10.100.0.3:53")]
                        .into_iter()
                        .collect(),
                    listeners: [ns("udp://10.200.0.1:53"), ns("udp://10.200.0.2:53")]
                        .into_iter()
                        .collect(),
                },
            )
            .await;

        let addresses: HashSet<_> = mgr.iter_addresses().collect();
        let listeners: HashSet<_> = mgr.iter_listeners().collect();

        assert_eq!(addresses.len(), 3);
        assert!(addresses.contains(&ns("udp://10.100.0.1:53")));
        assert!(addresses.contains(&ns("udp://10.100.0.2:53")));
        assert!(addresses.contains(&ns("udp://10.100.0.3:53")));

        assert_eq!(listeners.len(), 2);
        assert!(listeners.contains(&ns("udp://10.200.0.1:53")));
        assert!(listeners.contains(&ns("udp://10.200.0.2:53")));

        Ok(())
    }

    #[tokio::test]
    async fn collect_zones_filters_out_local_forwarders() -> anyhow::Result<()> {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let zone = Zone::try_from(&valid_zone_data(
            "filter-loop.test",
            "10.2.3.4",
            vec![
                "udp://10.0.0.10:53",
                "tcp://10.0.0.11:53",
                "udp://1.1.1.1:53",
            ],
        ))?;

        mgr.nodes
            .insert(
                Uuid::new_v4(),
                DnsNodeInfo {
                    digest: [1; 32],
                    zones: vec![zone].into(),
                    addresses: [ns("udp://10.0.0.10:53")].into_iter().collect(),
                    listeners: [ns("tcp://10.0.0.11:53")].into_iter().collect(),
                },
            )
            .await;

        let zone = mgr
            .collect_zones(&mgr.endpoints())
            .into_iter()
            .find(|zone| zone.origin.to_string() == "filter-loop.test.")
            .expect("test zone should exist");

        let forwarders = forwarders_of(&zone);

        assert_eq!(forwarders.len(), 1);
        assert!(forwarders.contains(&ns("udp://1.1.1.1:53")));

        Ok(())
    }

    #[tokio::test]
    async fn collect_zones_filters_cross_node_local_forwarders() -> anyhow::Result<()> {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());

        let node_a = snapshot_with(
            vec![valid_zone_data(
                "cross-node-filter.test",
                "10.8.8.8",
                vec![
                    "udp://10.50.0.1:53",
                    "udp://10.50.0.2:53",
                    "udp://8.8.8.8:53",
                ],
            )],
            vec!["udp://10.50.0.1:53"],
            vec![],
        );
        let node_b = snapshot_with(
            vec![valid_zone_data(
                "cross-node-helper.test",
                "10.9.9.9",
                vec![],
            )],
            vec![],
            vec!["udp://10.50.0.2:53"],
        );

        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(Uuid::new_v4(), node_a)).await;
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(Uuid::new_v4(), node_b)).await;

        let zone = mgr
            .collect_zones(&mgr.endpoints())
            .into_iter()
            .find(|zone| zone.origin.to_string() == "cross-node-filter.test.")
            .expect("test zone should exist");

        let forwarders = forwarders_of(&zone);

        assert_eq!(forwarders.len(), 1);
        assert!(forwarders.contains(&ns("udp://8.8.8.8:53")));

        Ok(())
    }

    #[tokio::test]
    async fn heartbeat_digest_resync_is_node_scoped() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let node_a = Uuid::new_v4();
        let node_b = Uuid::new_v4();

        let snap_a = snapshot_with(
            vec![valid_zone_data("scope-a.test", "10.60.0.1", vec![])],
            vec!["udp://10.60.0.2:53"],
            vec![],
        );
        let digest_a = snap_a.digest();

        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(node_a, snap_a)).await;

        let a_same = send_heartbeat(&mgr, heartbeat_digest_only(node_a, digest_a.into())).await;
        assert!(!a_same.resync);

        let b_unknown = send_heartbeat(&mgr, heartbeat_digest_only(node_b, vec![1, 2, 3])).await;
        assert!(b_unknown.resync);
    }

    #[tokio::test]
    async fn heartbeat_resync_after_node_idle_ttl_expiry() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let id = Uuid::new_v4();
        let snapshot = snapshot_with(
            vec![valid_zone_data("ttl.test", "10.9.9.9", vec![])],
            vec!["udp://10.9.0.1:53"],
            vec![],
        );
        let digest = snapshot.digest();

        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(id, snapshot)).await;
        let before_expiry = send_heartbeat(&mgr, heartbeat_digest_only(id, digest.to_vec())).await;
        assert!(!before_expiry.resync);

        sleep(DNS_NODE_TTI + Duration::from_millis(300)).await;

        let after_expiry = send_heartbeat(&mgr, heartbeat_digest_only(id, digest.into())).await;
        assert!(after_expiry.resync);
    }

    #[tokio::test]
    async fn idle_node_expiry_marks_dirty_on_next_heartbeat() {
        let mgr = DnsNodeMgr::with_socket_context(SocketContext::default());
        let stale = Uuid::new_v4();
        let snapshot = snapshot_with(
            vec![valid_zone_data("stale.test", "10.9.9.9", vec![])],
            vec!["udp://10.9.0.1:53"],
            vec!["udp://127.0.0.1:5353"],
        );
        let _ = send_heartbeat(&mgr, heartbeat_with_snapshot(stale, snapshot)).await;
        assert!(mgr.iter_listeners().next().is_some());

        sleep(DNS_NODE_TTI + Duration::from_millis(300)).await;
        reset_dirty(&mgr);

        let _ = send_heartbeat(&mgr, heartbeat_digest_only(Uuid::new_v4(), vec![])).await;
        assert!(mgr.dirty.catalog.peek());
        assert!(mgr.dirty.addresses.peek());
        assert!(mgr.dirty.listeners.peek());
        assert!(mgr.iter_listeners().next().is_none());
    }
}
