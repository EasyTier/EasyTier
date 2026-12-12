use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use easytier_core::config::PeerId;
use easytier_core::instance::CorePacketPlane;
use futures::{StreamExt, stream};
use moka::future::Cache;
use tokio::time::sleep;
use tracing::instrument;

use crate::common::global_ctx::ArcGlobalCtx;
use crate::dns::{DNS_PEER_REFRESH_ATTEMPTS, DNS_PEER_REFRESH_BACKOFF, DNS_PEER_TTI};
use crate::proto::common::RepeatedUrl;
use crate::proto::core_config::DnsZoneConfigRaw;
use crate::proto::dns::{
    DnsPeerMgrRpc, DnsPeerMgrRpcClientFactory, DnsPeerMgrRpcServer, DnsSnapshot,
    GetExportConfigRequest, GetExportConfigResponse,
};
use crate::proto::rpc_types;
use crate::proto::rpc_types::controller::BaseController;
use crate::utils::dirty::DirtyFlag;
use easytier_core::config::dns::ZoneConfigGroup;
use easytier_core::config::dns::{
    DnsExportConfig, NameServerAddr, NameServerAddrGroup, ZoneConfig,
};
use easytier_proto::CollectionExt as _;
use easytier_proto::utils::TransientDigest;

#[derive(Debug, Clone)]
pub(crate) struct DnsPeerInfo {
    pub(crate) digest: [u8; 32],
    pub(crate) zones: Vec<DnsZoneConfigRaw>,
}

impl TryFrom<DnsExportConfig> for DnsPeerInfo {
    type Error = anyhow::Error;

    fn try_from(value: DnsExportConfig) -> Result<Self, Self::Error> {
        let digest = value.digest();
        let zones = value.zones.unwrap_or_default();
        let _ = ZoneConfigGroup::try_from(zones.clone())?;
        Ok(Self {
            digest,
            zones: zones.items,
        })
    }
}

pub(crate) struct DnsPeerMgrInner {
    pub(crate) peers: Cache<PeerId, DnsPeerInfo>,
    pub dirty: DirtyFlag,

    packet_plane: Arc<CorePacketPlane>,
    global_ctx: ArcGlobalCtx,
}

impl std::fmt::Debug for DnsPeerMgrInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsPeerMgrInner")
            .field("my_peer_id", &self.packet_plane.my_peer_id())
            .field("dirty", &self.dirty)
            .finish()
    }
}

impl DnsPeerMgrInner {
    pub fn snapshot(&self) -> DnsSnapshot {
        let global_ctx = &self.global_ctx;

        let config = global_ctx.config.get_dns().unwrap_or_default();
        let zones: Vec<DnsZoneConfigRaw> = config
            .iter_zones(
                &global_ctx.get_hostname(),
                global_ctx.get_ipv4().map(|ip| ip.address()),
                global_ctx
                    .get_ipv6()
                    .map(|ip| ip.address())
                    .into_iter()
                    .collect(),
            )
            .map(ZoneConfig::into_raw)
            .chain(
                self.peers
                    .iter()
                    .flat_map(|(_, info)| info.zones.into_iter()),
            )
            .collect();

        let endpoints = |list: &NameServerAddrGroup| RepeatedUrl {
            items: list.iter().flat_map(NameServerAddr::endpoints).convert(),
        };

        DnsSnapshot {
            zones: Some(zones.into()),
            addresses: Some(endpoints(&config.addresses)),
            listeners: Some(endpoints(&config.listeners)),
        }
    }

    #[instrument(skip(self), level = "trace", ret)]
    pub async fn refresh(
        &self,
        peer_id: PeerId,
        mut attempts: usize,
        mut backoff: Duration,
    ) -> anyhow::Result<bool> {
        loop {
            attempts = attempts.saturating_sub(1);
            let result = self.try_refresh(peer_id).await;
            match &result {
                Ok(_) => {
                    tracing::trace!(?peer_id, "peer info refreshed");
                    return result;
                }
                Err(_) if attempts == 0 => {
                    self.peers.invalidate(&peer_id).await;
                    self.dirty.mark();
                    tracing::error!(
                        ?peer_id,
                        "exhausted all attempts to refresh peer info, invalidating cache"
                    );
                    return result;
                }
                Err(error) => {
                    tracing::error!(
                        ?error,
                        ?peer_id,
                        "failed to refresh peer info, retrying in {:?}",
                        backoff
                    );
                    sleep(backoff).await;
                    backoff *= 2;
                }
            }
        }
    }

    async fn try_refresh(&self, peer_id: PeerId) -> anyhow::Result<bool> {
        if peer_id == self.packet_plane.my_peer_id() {
            self.dirty.mark();
            return Ok(true);
        }

        let Some(route) = self.packet_plane.route_peer_info(peer_id).await else {
            if self.peers.remove(&peer_id).await.is_some() {
                tracing::debug!(?peer_id, "peer route disappeared, removing from cache");
                self.dirty.mark();
            }
            return Ok(true);
        };

        if self
            .peers
            .get(&peer_id)
            .await
            .is_some_and(|info| route.dns == info.digest)
        {
            return Ok(false);
        }

        if !route.dns.is_empty() {
            let info = self.fetch(peer_id).await.with_context(|| {
                format!("failed to fetch dns export config from peer {}", peer_id)
            })?;
            self.peers.insert(peer_id, info).await;
        } else {
            self.peers.invalidate(&peer_id).await;
        }

        self.dirty.mark();
        Ok(true)
    }

    #[instrument(skip(self), level = "trace", ret)]
    async fn fetch(&self, peer_id: PeerId) -> anyhow::Result<DnsPeerInfo> {
        self.packet_plane
            .peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<DnsPeerMgrRpcClientFactory<BaseController>>(
                self.packet_plane.my_peer_id(),
                peer_id,
                self.global_ctx.get_network_name(),
            )
            .get_export_config(BaseController::default(), GetExportConfigRequest {})
            .await
            .context("rpc call failed")?
            .try_into()
    }
}

#[async_trait::async_trait]
impl DnsPeerMgrRpc for DnsPeerMgrInner {
    type Controller = BaseController;

    async fn get_export_config(
        &self,
        _: Self::Controller,
        _: GetExportConfigRequest,
    ) -> rpc_types::error::Result<GetExportConfigResponse> {
        Ok(self.packet_plane.dns_export_config())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DnsPeerMgr(Arc<DnsPeerMgrInner>);

impl Deref for DnsPeerMgr {
    type Target = DnsPeerMgrInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DnsPeerMgr {
    pub fn new(packet_plane: Arc<CorePacketPlane>, global_ctx: ArcGlobalCtx) -> Self {
        Self(Arc::new(DnsPeerMgrInner {
            peers: Cache::builder().time_to_idle(DNS_PEER_TTI).build(),
            dirty: Default::default(),
            packet_plane,
            global_ctx,
        }))
    }

    pub fn register(&self) {
        self.packet_plane
            .peer_rpc_mgr()
            .rpc_server()
            .registry()
            .register(
                DnsPeerMgrRpcServer::new_arc(self.0.clone()),
                &self.global_ctx.get_network_name(),
            );
    }

    pub fn unregister(&self) -> Option<()> {
        self.packet_plane
            .peer_rpc_mgr()
            .rpc_server()
            .registry()
            .unregister(
                DnsPeerMgrRpcServer::new_arc(self.0.clone()),
                &self.global_ctx.get_network_name(),
            )
    }

    #[instrument(skip(self), level = "trace")]
    pub async fn reconcile(&self) {
        stream::iter(self.packet_plane.list_routes().await.into_iter())
            .map(|route| {
                let peer_id = route.peer_id;
                async move {
                    if let Err(error) = self
                        .refresh(peer_id, DNS_PEER_REFRESH_ATTEMPTS, DNS_PEER_REFRESH_BACKOFF)
                        .await
                    {
                        tracing::error!(?error, ?peer_id, "failed to refresh peer info");
                    }
                }
            })
            .buffer_unordered(32)
            .collect::<Vec<_>>()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tests::{
        connect_instances, has_exported_zone, start_test_instance, wait_route_appear,
    };
    use crate::instance::test_instance::TestInstance;
    use crate::proto::core_config::{
        DnsRecordRaw, DnsRecordType, DnsZoneConfigRaw, RepeatedDnsRecordRaw,
        RepeatedDnsZoneConfigRaw,
    };
    use crate::proto::dns::GetExportConfigRequest;
    use easytier_core::process_runtime::CoreProcessRuntime;
    use std::collections::HashSet;

    fn zone_raw(origin: &str, ip: &str) -> DnsZoneConfigRaw {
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
            export: Some(true),
            ..Default::default()
        }
    }

    fn export_config(zones: Vec<DnsZoneConfigRaw>) -> DnsExportConfig {
        DnsExportConfig {
            zones: Some(RepeatedDnsZoneConfigRaw { items: zones }),
        }
    }

    fn peer_info(digest: u8, origin: &str, ip: &str) -> DnsPeerInfo {
        DnsPeerInfo {
            digest: [digest; 32],
            zones: vec![zone_raw(origin, ip)],
        }
    }

    fn instance_config(name: &str, ipv4: &str, origin: &str, record_ip: &str) -> String {
        format!(
            r#"
instance_name = "{name}"
ipv4 = "{ipv4}"
listeners = []

[flags]
no_tun = true

[dns]
name = "{name}"
domain = "et.net."
addresses = ["udp://10.0.0.53:53"]
listeners = ["tcp://10.0.0.54:53"]

[[dns.zone]]
origin = "{origin}"
export = true
records = [{{ name = "@", type = "A", value = "{record_ip}" }}]
"#
        )
    }

    fn instance_config_without_dns(name: &str, ipv4: &str) -> String {
        format!(
            r#"
instance_name = "{name}"
ipv4 = "{ipv4}"
listeners = []

[flags]
no_tun = true

[dns]
disabled = true
addresses = []
listeners = []
"#
        )
    }

    async fn instance_with_zone(
        process: Arc<CoreProcessRuntime>,
        name: &str,
        ipv4: &str,
        origin: &str,
        record_ip: &str,
    ) -> TestInstance {
        start_test_instance(
            &instance_config(name, ipv4, origin, record_ip),
            process.clone(),
        )
        .await
    }

    fn dns_peer_mgr(inst: &TestInstance) -> DnsPeerMgr {
        DnsPeerMgr::new(
            inst.get_core_instance().packet_plane(),
            inst.get_global_ctx(),
        )
    }

    #[test]
    fn dns_peer_info_try_from_valid_config() {
        let info = DnsPeerInfo::try_from(export_config(vec![zone_raw(
            "valid.peer.test",
            "10.0.0.10",
        )]))
        .expect("valid export config should pass");
        assert_eq!(info.zones.len(), 1);
        assert!(!info.digest.is_empty());
    }

    #[test]
    fn dns_peer_info_try_from_invalid_zone_rejected() {
        let mut zone = zone_raw("valid.peer.test", "10.0.0.10");
        zone.origin = Some("not a name".to_owned());

        assert!(DnsPeerInfo::try_from(export_config(vec![zone])).is_err());
    }

    #[tokio::test]
    async fn snapshot_merges_local_and_cached_peer_zones() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "local-peer",
            "10.10.10.1",
            "local-custom.test",
            "10.10.10.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);
        mgr.peers
            .insert(999_999, peer_info(9, "peer-cache.test", "10.20.30.40"))
            .await;

        let snapshot = mgr.snapshot();
        assert!(has_exported_zone(&snapshot, "peer-cache.test"));
        assert!(has_exported_zone(&snapshot, "local-custom.test"));

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn snapshot_includes_local_addresses_and_listeners() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "local-addr",
            "10.10.11.1",
            "local-addr-zone.test",
            "10.10.11.11",
        )
        .await;
        let config = inst.get_global_ctx().config.get_dns().unwrap_or_default();
        let mgr = dns_peer_mgr(&inst);

        let snapshot = mgr.snapshot();
        let expected_addresses: HashSet<String> = config
            .addresses
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .map(|addr| addr.to_string())
            .collect();
        let expected_listeners: HashSet<String> = config
            .listeners
            .iter()
            .flat_map(NameServerAddr::endpoints)
            .map(|addr| addr.to_string())
            .collect();
        let got_addresses: HashSet<String> = snapshot
            .addresses
            .iter()
            .flat_map(|urls| urls.items.iter())
            .map(|url| NameServerAddr::try_from(url).unwrap().to_string())
            .collect();
        let got_listeners: HashSet<String> = snapshot
            .listeners
            .iter()
            .flat_map(|urls| urls.items.iter())
            .map(|url| NameServerAddr::try_from(url).unwrap().to_string())
            .collect();

        assert_eq!(got_addresses, expected_addresses);
        assert_eq!(got_listeners, expected_listeners);

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn snapshot_aggregates_zones_from_multiple_cached_peers() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "local-multi",
            "10.10.12.1",
            "local-multi.test",
            "10.10.12.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);
        mgr.peers
            .insert(11, peer_info(11, "peer-a.test", "10.20.30.41"))
            .await;
        mgr.peers
            .insert(12, peer_info(12, "peer-b.test", "10.20.30.42"))
            .await;

        let snapshot = mgr.snapshot();
        assert!(has_exported_zone(&snapshot, "peer-a.test"));
        assert!(has_exported_zone(&snapshot, "peer-b.test"));
        assert!(has_exported_zone(&snapshot, "local-multi.test"));

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn snapshot_with_peer_without_zones_keeps_local_snapshot() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "local-empty",
            "10.10.13.1",
            "local-empty-zone.test",
            "10.10.13.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);

        let before = mgr.snapshot();
        mgr.peers
            .insert(
                13,
                DnsPeerInfo {
                    digest: [13; 32],
                    zones: vec![],
                },
            )
            .await;
        let after = mgr.snapshot();

        assert_eq!(before, after);

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn get_export_config_returns_the_advertised_export() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "export-peer",
            "10.10.20.1",
            "exported-zone.test",
            "10.10.20.20",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);

        let got = DnsPeerMgrRpc::get_export_config(
            mgr.0.as_ref(),
            BaseController::default(),
            GetExportConfigRequest {},
        )
        .await
        .expect("get_export_config should succeed");

        // Peers compare this against the digest the route advertises.
        assert_eq!(
            got,
            inst.get_core_instance().packet_plane().dns_export_config()
        );
        assert!(
            got.zones
                .iter()
                .flat_map(|zones| &zones.items)
                .any(|zone| zone.origin.as_deref() == Some("exported-zone.test"))
        );

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn refresh_self_peer_marks_dirty_only() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "self-peer",
            "10.10.30.1",
            "self-zone.test",
            "10.10.30.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);
        let my_id = inst.get_core_instance().peer_id();

        mgr.dirty.reset();
        mgr.try_refresh(my_id).await.unwrap();

        assert!(mgr.dirty.peek());

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn refresh_missing_route_noop_and_not_dirty() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "solo-peer",
            "10.10.31.1",
            "solo-zone.test",
            "10.10.31.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);

        mgr.dirty.reset();
        mgr.try_refresh(987_654).await.unwrap();

        assert!(!mgr.dirty.peek());

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn refresh_same_digest_skips_fetch_and_not_mark_dirty() {
        let process = CoreProcessRuntime::new();
        let mut local = instance_with_zone(
            process.clone(),
            "local-same",
            "10.10.40.1",
            "local-same.test",
            "10.10.40.10",
        )
        .await;
        let mut remote = instance_with_zone(
            process.clone(),
            "remote-same",
            "10.10.40.2",
            "remote-same.test",
            "10.10.40.20",
        )
        .await;
        connect_instances(&local, &remote);
        let remote_id = remote.get_core_instance().peer_id();
        wait_route_appear(&local, remote_id).await;

        let mgr = dns_peer_mgr(&local);
        let digest: [u8; 32] = local
            .get_core_instance()
            .packet_plane()
            .route_peer_info(remote_id)
            .await
            .expect("remote route should exist")
            .dns
            .try_into()
            .expect("route dns digest should be 32 bytes");
        mgr.peers
            .insert(
                remote_id,
                DnsPeerInfo {
                    digest,
                    zones: vec![zone_raw("cached-same.test", "10.10.40.9")],
                },
            )
            .await;

        mgr.dirty.reset();
        mgr.try_refresh(remote_id).await.unwrap();
        sleep(Duration::from_millis(50)).await;

        assert!(!mgr.dirty.peek());

        local.clear_resources().await;
        remote.clear_resources().await;
    }

    #[tokio::test]
    async fn refresh_remote_peer_fetches_and_updates_snapshot() {
        let process = CoreProcessRuntime::new();
        let mut local = instance_with_zone(
            process.clone(),
            "local-refresh",
            "10.10.50.1",
            "local-refresh.test",
            "10.10.50.10",
        )
        .await;
        let mut remote = instance_with_zone(
            process.clone(),
            "remote-refresh",
            "10.10.50.2",
            "remote-export.test",
            "10.10.50.20",
        )
        .await;
        let local_dns = dns_peer_mgr(&local);
        let remote_dns = dns_peer_mgr(&remote);
        remote_dns.register();

        connect_instances(&local, &remote);
        let remote_id = remote.get_core_instance().peer_id();
        wait_route_appear(&local, remote_id).await;

        local_dns.dirty.reset();
        local_dns.try_refresh(remote_id).await.unwrap();

        assert!(local_dns.dirty.peek());
        assert!(has_exported_zone(
            &local_dns.snapshot(),
            "remote-export.test"
        ));

        local.clear_resources().await;
        remote.clear_resources().await;
    }

    #[tokio::test]
    async fn multi_peer_refresh_updates_only_target_peer_snapshot_data() {
        let process = CoreProcessRuntime::new();
        let mut local = instance_with_zone(
            process.clone(),
            "local-multi-refresh",
            "10.10.60.1",
            "local-multi-refresh.test",
            "10.10.60.10",
        )
        .await;
        let mut peer_a = instance_with_zone(
            process.clone(),
            "peer-a",
            "10.10.60.2",
            "remote-a.test",
            "10.10.60.20",
        )
        .await;
        let mut peer_b = instance_with_zone(
            process.clone(),
            "peer-b",
            "10.10.60.3",
            "remote-b.test",
            "10.10.60.30",
        )
        .await;
        let local_dns = dns_peer_mgr(&local);
        let peer_a_dns = dns_peer_mgr(&peer_a);
        peer_a_dns.register();
        let peer_b_dns = dns_peer_mgr(&peer_b);
        peer_b_dns.register();

        connect_instances(&local, &peer_a);
        connect_instances(&local, &peer_b);
        wait_route_appear(&local, peer_a.get_core_instance().peer_id()).await;
        wait_route_appear(&local, peer_b.get_core_instance().peer_id()).await;

        local_dns
            .try_refresh(peer_a.get_core_instance().peer_id())
            .await
            .unwrap();

        let snapshot = local_dns.snapshot();
        assert!(has_exported_zone(&snapshot, "remote-a.test"));
        assert!(!has_exported_zone(&snapshot, "remote-b.test"));

        local.clear_resources().await;
        peer_a.clear_resources().await;
        peer_b.clear_resources().await;
    }

    #[tokio::test]
    async fn refresh_peer_with_disabled_dns_invalidates_only_target_peer_cache() {
        let process = CoreProcessRuntime::new();
        let mut local = instance_with_zone(
            process.clone(),
            "local-invalidate",
            "10.10.70.1",
            "local-invalidate.test",
            "10.10.70.10",
        )
        .await;
        let mut fail_peer = start_test_instance(
            &instance_config_without_dns("peer-disabled", "10.10.70.2"),
            process.clone(),
        )
        .await;
        let mut keep_peer = instance_with_zone(
            process.clone(),
            "peer-keep",
            "10.10.70.3",
            "peer-keep.test",
            "10.10.70.30",
        )
        .await;
        let local_dns = dns_peer_mgr(&local);
        local_dns.register();
        let keep_dns = dns_peer_mgr(&keep_peer);
        keep_dns.register();

        let fail_id = fail_peer.get_core_instance().peer_id();
        let keep_id = keep_peer.get_core_instance().peer_id();

        local_dns
            .peers
            .insert(fail_id, peer_info(1, "cached-fail.test", "10.10.70.21"))
            .await;
        local_dns
            .peers
            .insert(keep_id, peer_info(2, "cached-keep.test", "10.10.70.22"))
            .await;

        connect_instances(&local, &fail_peer);
        connect_instances(&local, &keep_peer);
        wait_route_appear(&local, fail_id).await;
        wait_route_appear(&local, keep_id).await;

        local_dns.dirty.reset();
        local_dns
            .refresh(fail_id, Default::default(), Default::default())
            .await
            .unwrap();

        assert!(local_dns.dirty.peek());
        assert!(local_dns.peers.get(&fail_id).await.is_none());
        assert!(local_dns.peers.get(&keep_id).await.is_some());

        local.clear_resources().await;
        fail_peer.clear_resources().await;
        keep_peer.clear_resources().await;
    }

    #[tokio::test]
    async fn multi_peer_mixed_digest_changes_only_mark_for_changed_peer() {
        let process = CoreProcessRuntime::new();
        let mut local = instance_with_zone(
            process.clone(),
            "local-mixed",
            "10.10.80.1",
            "local-mixed.test",
            "10.10.80.10",
        )
        .await;
        let mut changed_peer = instance_with_zone(
            process.clone(),
            "peer-changed",
            "10.10.80.2",
            "peer-changed.test",
            "10.10.80.20",
        )
        .await;
        let mut unchanged_peer = instance_with_zone(
            process.clone(),
            "peer-unchanged",
            "10.10.80.3",
            "peer-unchanged.test",
            "10.10.80.30",
        )
        .await;
        let local_dns = dns_peer_mgr(&local);
        let changed_dns = dns_peer_mgr(&changed_peer);
        changed_dns.register();
        let unchanged_dns = dns_peer_mgr(&unchanged_peer);
        unchanged_dns.register();

        connect_instances(&local, &changed_peer);
        connect_instances(&local, &unchanged_peer);
        let changed_id = changed_peer.get_core_instance().peer_id();
        let unchanged_id = unchanged_peer.get_core_instance().peer_id();
        wait_route_appear(&local, changed_id).await;
        wait_route_appear(&local, unchanged_id).await;

        let unchanged_digest: [u8; 32] = local
            .get_core_instance()
            .packet_plane()
            .route_peer_info(unchanged_id)
            .await
            .expect("unchanged route should exist")
            .dns
            .try_into()
            .expect("route dns digest should be 32 bytes");

        local_dns
            .peers
            .insert(
                changed_id,
                peer_info(0, "stale-changed.test", "10.10.80.21"),
            )
            .await;
        local_dns
            .peers
            .insert(
                unchanged_id,
                DnsPeerInfo {
                    digest: unchanged_digest,
                    zones: vec![zone_raw("cached-unchanged.test", "10.10.80.22")],
                },
            )
            .await;

        local_dns.dirty.reset();
        local_dns.try_refresh(changed_id).await.unwrap();
        assert!(local_dns.dirty.peek());

        local_dns.dirty.reset();
        local_dns.try_refresh(unchanged_id).await.unwrap();
        assert!(!local_dns.dirty.peek());

        let unchanged_cache = local_dns
            .peers
            .get(&unchanged_id)
            .await
            .expect("unchanged peer cache should stay");
        assert_eq!(
            unchanged_cache.zones,
            vec![zone_raw("cached-unchanged.test", "10.10.80.22")]
        );

        local.clear_resources().await;
        changed_peer.clear_resources().await;
        unchanged_peer.clear_resources().await;
    }

    #[tokio::test]
    async fn snapshot_removes_cached_peer_zone_after_tti_expire() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "local-tti",
            "10.10.90.1",
            "local-tti.test",
            "10.10.90.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);

        mgr.peers
            .insert(66_666, peer_info(6, "cached-expire.test", "10.10.90.20"))
            .await;
        assert!(has_exported_zone(&mgr.snapshot(), "cached-expire.test"));

        let deadline = tokio::time::Instant::now() + DNS_PEER_TTI + Duration::from_secs(3);
        loop {
            let snapshot = mgr.snapshot();
            if !has_exported_zone(&snapshot, "cached-expire.test") {
                assert!(has_exported_zone(&snapshot, "local-tti.test"));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cached peer zone did not expire within the TTI window"
            );
            sleep(Duration::from_millis(100)).await;
        }

        inst.clear_resources().await;
    }

    #[tokio::test]
    async fn register_then_unregister_returns_some() {
        let process = CoreProcessRuntime::new();
        let mut inst = instance_with_zone(
            process.clone(),
            "register-peer",
            "10.10.91.1",
            "register-zone.test",
            "10.10.91.10",
        )
        .await;
        let mgr = dns_peer_mgr(&inst);

        mgr.register();
        assert!(mgr.unregister().is_some());

        inst.clear_resources().await;
    }
}
