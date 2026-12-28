use std::{any::Any, net::IpAddr, sync::Arc};

use url::Url;

use crate::{
    config::peers::AclWhitelistSnapshot,
    connectivity::manual::ManualConnectorSnapshot,
    foundation::stats::MetricSnapshot,
    peers::{
        conn::peer_conn::PeerConnId,
        credential_manager::{
            CredentialCreateOptions, CredentialInfo, CredentialUpsertOptions, GeneratedCredential,
        },
        peer_manager::PeerSnapshot,
    },
};

use super::{CoreInstance, CoreInstanceHost, CorePacketPlane};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    pub fn instance_id(&self) -> uuid::Uuid {
        self.peer_manager.instance_id()
    }

    pub fn instance_name(&self) -> &str {
        &self.instance_name
    }

    pub fn add_connector(&self, url: Url) -> anyhow::Result<()> {
        self.manual
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("inbound-only connectivity has no outbound connectors"))?
            .add_connector(url)
    }

    pub fn remove_connector(&self, url: &Url) -> bool {
        self.manual
            .as_ref()
            .is_some_and(|manual| manual.remove_connector(url))
    }

    pub fn clear_connectors(&self) {
        if let Some(manual) = &self.manual {
            manual.clear_connectors();
        }
    }

    pub fn list_connectors(&self) -> Vec<ManualConnectorSnapshot> {
        self.manual
            .as_ref()
            .map(|manual| manual.list_connectors())
            .unwrap_or_default()
    }

    pub fn running_listeners(&self) -> Vec<Url> {
        self.running_listeners.running_listeners()
    }

    pub fn peer_id(&self) -> crate::config::PeerId {
        self.peer_manager.my_peer_id()
    }

    pub fn packet_plane(&self) -> Arc<CorePacketPlane> {
        self.packet_plane.clone()
    }

    /// Recovers the concrete Host runtime Adapter for host-specific integration.
    pub fn runtime_host<T: super::InstanceRuntimeHost>(&self) -> Option<&T> {
        let runtime_host: &dyn Any = self.instance_runtime.as_ref();
        runtime_host.downcast_ref()
    }

    pub fn attach_tun_fd(&self, fd: i32) -> anyhow::Result<()> {
        self.instance_runtime.attach_tun_fd(fd)
    }

    pub fn latest_error(&self) -> Option<String> {
        self.latest_error.read().clone()
    }

    pub fn is_ready(&self) -> bool {
        self.state() == super::CoreInstanceState::Running
    }

    pub fn management_events(&self) -> Vec<String> {
        self.instance_runtime.management_events()
    }

    pub fn global_peer_map_snapshot(&self) -> crate::proto::peer_rpc::GetGlobalPeerMapResponse {
        self.peer_center.global_peer_map_snapshot()
    }

    pub async fn peer_snapshots(&self) -> Vec<PeerSnapshot> {
        self.peer_manager.list_peer_snapshots().await
    }

    pub async fn node_snapshot(&self) -> crate::peers::peer_manager::NodeSnapshot {
        let mut snapshot = self
            .peer_manager
            .node_snapshot(self.running_listeners())
            .await;
        if let Some(direct) = &self.direct {
            snapshot.ip_list = direct
                .local_address_observations_with_stun(&snapshot.stun_info)
                .await;
        }
        snapshot
    }

    pub async fn route_snapshots(&self) -> Vec<crate::proto::core_peer::peer::Route> {
        self.peer_manager.list_route_snapshots().await
    }

    pub async fn dump_route(&self) -> String {
        self.peer_manager.dump_route().await
    }

    pub async fn local_public_ipv6_info(
        &self,
    ) -> crate::proto::core_peer::peer::ListPublicIpv6InfoResponse {
        self.peer_manager.local_public_ipv6_info().await
    }

    pub async fn foreign_network_route_infos(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkInfos {
        self.peer_manager.foreign_network_route_infos().await
    }

    pub async fn foreign_network_snapshots(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, crate::peers::foreign_network::ForeignNetworkEntryInfo>
    {
        self.peer_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    pub async fn foreign_network_route_summary(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkSummary {
        self.peer_manager.foreign_network_route_summary().await
    }

    /// Relay traffic of every foreign network this (shared) node has served.
    pub fn foreign_network_traffic(
        &self,
    ) -> Vec<crate::peers::foreign_network::NetworkTrafficSnapshot> {
        self.peer_manager
            .foreign_network_manager()
            .list_foreign_network_traffic()
    }

    /// The node-wide relay traffic policy applied to foreign networks.
    pub fn foreign_network_traffic_policy(
        &self,
    ) -> crate::peers::foreign_network::ForeignTrafficPolicySummary {
        self.peer_manager
            .foreign_network_manager()
            .foreign_traffic_policy_summary()
    }

    pub fn set_foreign_network_rate_limit(&self, network_name: &str, bps: Option<u64>) {
        self.peer_manager
            .foreign_network_manager()
            .set_foreign_network_rate_limit(network_name, bps)
    }

    pub async fn ban_foreign_network(
        &self,
        network_name: &str,
        duration: Option<std::time::Duration>,
        reason: String,
    ) -> usize {
        self.peer_manager
            .foreign_network_manager()
            .ban_foreign_network(network_name, duration, reason)
            .await
    }

    pub fn unban_foreign_network(&self, network_name: &str) -> bool {
        self.peer_manager
            .foreign_network_manager()
            .unban_foreign_network(network_name)
    }

    pub fn reset_foreign_network_traffic(&self, network_name: Option<&str>) -> usize {
        self.peer_manager
            .foreign_network_manager()
            .reset_foreign_network_traffic(network_name)
    }

    pub fn set_foreign_relay_total_limit(&self, bps: Option<Option<u64>>) {
        self.peer_manager
            .foreign_network_manager()
            .set_foreign_relay_total_limit(bps)
    }

    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.peer_manager.acl_stats()
    }

    pub fn acl_whitelist_snapshot(&self) -> AclWhitelistSnapshot {
        let config = self.runtime_config.snapshot();
        AclWhitelistSnapshot::from(&config.services.acl)
    }

    pub fn generate_credential(
        &self,
        options: CredentialCreateOptions,
    ) -> anyhow::Result<GeneratedCredential> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can generate credentials");
        }
        if options.ttl.is_zero() {
            anyhow::bail!("ttl_seconds must be positive");
        }
        let generated = self
            .peer_manager
            .credential_manager()
            .generate_credential_with_options(options)
            .map_err(anyhow::Error::msg)?;
        self.peer_manager.notify_credential_changed();
        Ok(generated)
    }

    pub fn revoke_credential(&self, credential_id: &str) -> anyhow::Result<bool> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can revoke credentials");
        }
        let revoked = self
            .peer_manager
            .credential_manager()
            .revoke_credential(credential_id)
            .map_err(anyhow::Error::msg)?;
        if revoked {
            self.peer_manager.notify_credential_changed();
        }
        Ok(revoked)
    }

    pub fn upsert_credential(&self, options: CredentialUpsertOptions) -> anyhow::Result<bool> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can import credentials");
        }
        let changed = self
            .peer_manager
            .credential_manager()
            .upsert_credential(options)
            .map_err(anyhow::Error::msg)?;
        if changed {
            self.peer_manager.notify_credential_changed();
        }
        Ok(changed)
    }

    pub fn credential_snapshots(&self) -> Vec<CredentialInfo> {
        self.peer_manager.credential_manager().list_credentials()
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn credential_manager(
        &self,
    ) -> Arc<crate::peers::credential_manager::CredentialManager> {
        self.peer_manager.credential_manager()
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn notify_credential_changed(&self) {
        self.peer_manager.notify_credential_changed();
    }

    pub fn metric_snapshots(&self) -> Vec<MetricSnapshot> {
        self.peer_manager.stats_manager().get_all_metrics()
    }

    pub fn prometheus_metrics(&self) -> String {
        self.peer_manager.stats_manager().export_prometheus()
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: crate::config::PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), crate::peers::error::Error> {
        self.peer_manager.close_peer_conn(peer_id, conn_id).await
    }

    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        self.peer_manager.update_exit_nodes(exit_nodes).await;
    }

    pub async fn refresh_acl_groups(&self) {
        self.peer_manager.get_route().refresh_acl_groups().await;
    }
}
