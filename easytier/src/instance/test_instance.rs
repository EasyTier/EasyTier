//! Test-only convenience around the production CoreInstance composition.

use std::{net::Ipv4Addr, sync::Arc};

use easytier_core::{
    config::toml::TomlConfig,
    connectivity::stun::StunSocketMapper,
    instance::{CoreConnectivityConfig, CoreInstance},
    process_runtime::CoreProcessRuntime,
};

use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
use tokio::sync::mpsc;

#[cfg(feature = "tun")]
use crate::instance::shared_virtual_nic::{ArcSharedVirtualNicRegistry, SharedVirtualNicRegistry};
use crate::{
    common::global_ctx::{ArcGlobalCtx, GlobalCtx},
    instance::{
        composition::{
            NativeCoreInstance, runtime_core_host_adapters,
            runtime_core_host_adapters_with_packet_egress,
        },
        config::test_core_instance_config,
        runtime_host::NativeInstanceRuntimeHost,
    },
    socket::udp::RuntimeUdpSocket,
};
#[cfg(feature = "tun")]
use tokio::sync::Mutex;

pub(crate) fn packet_test_instance(
    ctx: ArcGlobalCtx,
    configure: impl FnOnce(&mut CoreConnectivityConfig),
) -> (Arc<NativeCoreInstance>, mpsc::Receiver<Vec<u8>>) {
    let mut config = test_core_instance_config(&ctx);
    let connectivity = &mut config.connectivity;
    connectivity.stun.udp_servers.clear();
    connectivity.stun.tcp_servers.clear();
    connectivity.stun.udp_v6_servers.clear();
    connectivity.direct.testing = true; // Allow dialing loopback listeners.
    configure(connectivity);
    let (sink, packets) = mpsc::channel(16);
    let adapters = runtime_core_host_adapters(ctx, CoreProcessRuntime::new(), Arc::new(sink));
    (NativeCoreInstance::new(config, adapters).unwrap(), packets)
}

pub(crate) fn ipv4_udp_test_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut bytes = vec![0; 28];
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(28);
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Udp);
    ip.set_src_addr(src);
    ip.set_dst_addr(dst);
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp.set_src_port(10000);
    udp.set_dst_port(10001);
    udp.set_len(8);
    udp.fill_checksum(&src.into(), &dst.into());
    bytes
}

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
