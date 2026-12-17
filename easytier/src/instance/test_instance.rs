//! Test-only convenience around the production CoreInstance composition.

use std::sync::Arc;

use easytier_core::{
    config::toml::TomlConfig, connectivity::stun::StunSocketMapper, instance::CoreInstance,
    process_runtime::CoreProcessRuntime,
};

#[cfg(feature = "tun")]
use crate::instance::shared_virtual_nic::{ArcSharedVirtualNicRegistry, SharedVirtualNicRegistry};
use crate::{
    common::global_ctx::{ArcGlobalCtx, GlobalCtx},
    instance::{
        composition::{NativeCoreInstance, runtime_core_host_adapters_with_packet_egress},
        runtime_host::NativeInstanceRuntimeHost,
    },
    socket::udp::RuntimeUdpSocket,
};
#[cfg(feature = "tun")]
use tokio::sync::Mutex;

pub(crate) struct TestInstance {
    core: Arc<NativeCoreInstance>,
    global_ctx: ArcGlobalCtx,
}

impl TestInstance {
    pub fn new_with_process_runtime(
        config: TomlConfig,
        process_runtime: Arc<CoreProcessRuntime>,
    ) -> Self {
        Self::compose(
            config,
            process_runtime,
            #[cfg(feature = "tun")]
            Arc::new(Mutex::new(SharedVirtualNicRegistry::new())),
            |_| {},
        )
    }

    #[cfg(feature = "tun")]
    pub fn new_with_process_runtime_and_shared_virtual_nic_registry(
        config: TomlConfig,
        process_runtime: Arc<CoreProcessRuntime>,
        shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
    ) -> Self {
        Self::compose(config, process_runtime, shared_virtual_nic_registry, |_| {})
    }

    #[cfg(feature = "tun")]
    pub fn new_shared_virtual_nic_registry() -> ArcSharedVirtualNicRegistry {
        Arc::new(Mutex::new(SharedVirtualNicRegistry::new()))
    }

    pub fn new_with_process_runtime_and_stun_provider(
        config: TomlConfig,
        process_runtime: Arc<CoreProcessRuntime>,
        provider: Box<dyn StunSocketMapper<RuntimeUdpSocket>>,
    ) -> Self {
        let provider: Arc<dyn StunSocketMapper<RuntimeUdpSocket>> = Arc::from(provider);
        Self::compose(
            config,
            process_runtime,
            #[cfg(feature = "tun")]
            Arc::new(Mutex::new(SharedVirtualNicRegistry::new())),
            move |adapters| {
                adapters.replace_stun_provider(provider);
            },
        )
    }

    fn compose(
        config: TomlConfig,
        process_runtime: Arc<CoreProcessRuntime>,
        #[cfg(feature = "tun")] shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
        customize: impl FnOnce(
            &mut easytier_core::instance::CoreHostAdapters<
                crate::instance::host::NativeInstanceHost,
            >,
        ),
    ) -> Self {
        let global_ctx = Arc::new(GlobalCtx::new(config.clone()));
        let runtime_host = NativeInstanceRuntimeHost::new(
            global_ctx.clone(),
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry,
        );
        let mut adapters = runtime_core_host_adapters_with_packet_egress(
            global_ctx.clone(),
            process_runtime,
            runtime_host.clone(),
        );
        customize(&mut adapters);
        adapters.instance_runtime = runtime_host;
        let core = CoreInstance::from_toml(config, adapters)
            .expect("test CoreInstance composition should be valid");
        Self { core, global_ctx }
    }

    pub async fn run(&mut self) -> anyhow::Result<()> {
        self.core.start().await
    }

    pub async fn clear_resources(&mut self) {
        self.core.stop().await;
    }

    pub fn get_core_instance(&self) -> Arc<NativeCoreInstance> {
        self.core.clone()
    }

    pub fn get_global_ctx(&self) -> ArcGlobalCtx {
        self.global_ctx.clone()
    }

    pub fn get_config_patcher(&self) -> TestConfigPatcher {
        TestConfigPatcher {
            core: self.core.clone(),
        }
    }
}

pub(crate) struct TestConfigPatcher {
    core: Arc<NativeCoreInstance>,
}

impl TestConfigPatcher {
    pub async fn apply_patch(
        &self,
        patch: crate::proto::api::config::InstanceConfigPatch,
    ) -> anyhow::Result<()> {
        easytier_core::management::apply_config_patch(&self.core, patch, None).await
    }
}

#[cfg(test)]
mod tests {
    use easytier_core::config::{
        normalize_secure_mode_config,
        toml::{ConfigLoader as _, TomlConfig},
    };

    use super::*;

    #[cfg(feature = "endpoint-discovery")]
    #[tokio::test]
    async fn derp_runtime_updates_start_replace_and_stop_map_fetches() {
        use crate::proto::api::config::InstanceConfigPatch;
        use tokio::{io::AsyncReadExt, net::TcpListener, time::Duration};

        let config = TomlConfig::new_from_str(
            r#"
            stun_servers = []
            [network_identity]
            network_name = "derp-runtime"
            network_secret = "test shared 12345678"
            [secure_mode]
            enabled = true
            [flags]
            no_tun = true
            bind_device = false
        "#,
        )
        .unwrap();
        let mut instance =
            TestInstance::new_with_process_runtime(config, CoreProcessRuntime::new());
        instance.run().await.unwrap();
        let patcher = instance.get_config_patcher();
        let mut sockets = Vec::new();
        let mut previous = None;
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            patcher
                .apply_patch(InstanceConfigPatch {
                    enable_derp: Some(true),
                    derp_map_url: Some(format!("https://{}/map", listener.local_addr().unwrap())),
                    ..Default::default()
                })
                .await
                .unwrap();
            let (stream, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
                .await
                .unwrap()
                .unwrap();
            sockets.push(stream);
            let peers = instance.core.peer_snapshots().await;
            assert_eq!(peers.len(), 1);
            let overlay = peers[0].peer_id;
            assert_ne!(previous.replace(overlay), Some(overlay));
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let routes = instance.core.peer_manager().list_route_snapshots().await;
                    if let [route] = routes.as_slice()
                        && route.peer_id == overlay
                    {
                        assert!(route.ipv4_addr.is_none() && route.ipv6_addr.is_none());
                        let flags = route.feature_flag.unwrap();
                        assert!(
                            flags.overlay_owner_peer_id == Some(instance.core.peer_id())
                                && flags.avoid_relay_data
                                && flags.disable_p2p
                        );
                        assert!(!flags.disable_relay_data);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            if sockets.len() == 1 {
                let ring = &peers[0].conns[0].conn_id;
                instance
                    .core
                    .close_peer_conn(overlay, &ring.parse().unwrap())
                    .await
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        if instance.core.peer_snapshots().await.iter().any(|peer| {
                            peer.peer_id == overlay
                                && peer.conns.iter().any(|conn| &conn.conn_id != ring)
                        }) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap();
            }
        }
        patcher
            .apply_patch(InstanceConfigPatch {
                enable_derp: Some(false),
                derp_map_url: Some(String::new()),
                ..Default::default()
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !instance.core.peer_snapshots().await.is_empty()
                || !instance
                    .core
                    .peer_manager()
                    .list_route_snapshots()
                    .await
                    .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        for mut socket in sockets {
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut Vec::new()))
                .await
                .unwrap()
                .unwrap();
        }
        instance.clear_resources().await;
    }

    #[cfg(feature = "endpoint-discovery")]
    #[tokio::test]
    #[ignore = "connects two native instances to public tailcat relays"]
    async fn derp_bootstrap_without_initial_peers() {
        use easytier_core::config::toml::NetworkIdentity;
        use easytier_proto::{
            peer_rpc::{DirectConnectorRpc, DirectConnectorRpcClientFactory, GetIpListRequest},
            rpc_types::controller::BaseController,
        };
        use std::time::Duration;
        let identity = NetworkIdentity::new(
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        let build = || {
            let config = TomlConfig::default();
            config.set_network_identity(identity.clone());
            config.set_listeners(vec!["tcp://127.0.0.1:0".parse().unwrap()]);
            config.set_stun_servers(Some(Vec::new()));
            let mut flags = config.get_flags();
            flags.no_tun = true;
            flags.bind_device = false;
            flags.disable_p2p = true;
            flags.enable_derp = true;
            config.set_flags(flags);
            TestInstance::new_with_process_runtime(config, CoreProcessRuntime::new())
        };
        let mut left = build();
        let mut right = build();
        left.run().await.unwrap();
        right.run().await.unwrap();
        let mut phase = "discovering peers and exchanging routes via DERP";
        let result = tokio::time::timeout(Duration::from_secs(100), async {
            let listener = right
                .core
                .running_listeners()
                .into_iter()
                .find(|url| url.scheme() == "tcp")
                .unwrap();
            let dst = right.core.peer_id();
            let rpc = left
                .core
                .peer_manager()
                .get_peer_rpc_mgr()
                .rpc_client()
                .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
                left.core.peer_id(),
                dst,
                identity.network_name.clone(),
            );
            for physical in [false, true, false] {
                if physical {
                    phase = "establishing the TCP connection";
                    left.core.add_connector(listener.clone()).unwrap();
                }
                for (local, remote) in [(&left, &right), (&right, &left)] {
                    let peers = local.core.peer_manager();
                    let target = remote.core.peer_id();
                    loop {
                        let routes = peers.list_route_snapshots().await;
                        let hop = routes
                            .iter()
                            .find(|route| route.peer_id == target)
                            .map(|route| route.next_hop_peer_id);
                        let overlay = routes
                            .iter()
                            .find(|route| {
                                route.feature_flag.is_some_and(|flags| {
                                    flags.overlay_owner_peer_id == Some(local.core.peer_id())
                                })
                            })
                            .map(|route| route.peer_id);
                        if peers.has_directly_connected_conn(target) == physical
                            && overlay.is_some()
                            && hop == if physical { Some(target) } else { overlay }
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                rpc.get_ip_list(BaseController::default(), GetIpListRequest {})
                    .await
                    .unwrap_or_else(|error| panic!("RPC failed while {phase}: {error:?}"));
                if physical {
                    let peer = left
                        .core
                        .peer_snapshots()
                        .await
                        .into_iter()
                        .find(|peer| peer.peer_id == dst)
                        .unwrap();
                    let selected = peer.default_conn_id.unwrap();
                    assert_eq!(peer.conns.len(), 1);
                    assert!(peer.directly_connected_conns.contains(&selected));
                    phase = "returning to the existing DERP connection";
                    assert!(left.core.remove_connector(&listener));
                    left.core.close_peer_conn(dst, &selected).await.unwrap();
                }
            }
        })
        .await;
        left.clear_resources().await;
        right.clear_resources().await;
        result.unwrap_or_else(|_| panic!("timed out {phase}: {:?}", left.core.management_events()));
    }

    #[tokio::test]
    async fn composition_preserves_secure_admin_identity() {
        let config = TomlConfig::default();
        config.set_secure_mode(Some(
            normalize_secure_mode_config(crate::proto::common::SecureModeConfig {
                enabled: true,
                ..Default::default()
            })
            .unwrap(),
        ));

        let instance = TestInstance::new_with_process_runtime(config, CoreProcessRuntime::new());

        assert_eq!(
            instance
                .get_global_ctx()
                .config
                .get_network_identity()
                .network_secret
                .as_deref(),
            Some("")
        );
    }
}
