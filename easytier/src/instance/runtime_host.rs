use std::sync::Arc;

#[cfg(feature = "web-client")]
use easytier_core::config::runtime::CoreInstanceRuntimeConfig;
use easytier_core::{
    gateway::dhcp::DhcpHost, host::packet::HostPacketReceiver, instance::CorePacketPlane,
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::common::global_ctx::ArcGlobalCtx;
#[cfg(feature = "tun")]
use crate::instance::shared_virtual_nic::ArcSharedVirtualNicRegistry;

mod dhcp;
mod event_journal;
mod implementation;
#[cfg(feature = "tun")]
mod tun_common;
#[cfg(not(feature = "tun"))]
#[path = "runtime_host/tun_disabled.rs"]
mod tun_runtime;
#[cfg(all(feature = "tun", not(mobile)))]
#[path = "runtime_host/tun_desktop.rs"]
mod tun_runtime;
#[cfg(all(feature = "tun", mobile))]
#[path = "runtime_host/tun_mobile.rs"]
mod tun_runtime;

use super::runtime_executor::NativeInstanceExecutor;
use event_journal::EventJournal;
use tun_runtime::NativeTunRuntime;

#[cfg(feature = "magic-dns")]
#[derive(Clone)]
pub(crate) struct DnsTunHandle {
    #[cfg(feature = "tun")]
    nic: tun_common::TunNicState,
}

#[cfg(feature = "magic-dns")]
impl std::fmt::Debug for DnsTunHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsTunHandle").finish_non_exhaustive()
    }
}

#[cfg(feature = "magic-dns")]
impl DnsTunHandle {
    #[cfg(feature = "tun")]
    fn new(nic: tun_common::TunNicState) -> Self {
        Self { nic }
    }

    #[cfg(not(feature = "tun"))]
    fn new() -> Self {
        Self {}
    }

    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        #[cfg(feature = "tun")]
        {
            Self::new(tun_common::TunNicState::empty())
        }
        #[cfg(not(feature = "tun"))]
        {
            Self::new()
        }
    }

    #[cfg(all(feature = "tun", not(mobile)))]
    pub(crate) async fn ifname(&self) -> Option<String> {
        self.nic.ifname().await
    }

    pub(crate) async fn set_dns_ips(&self, ips: std::collections::BTreeSet<std::net::IpAddr>) {
        #[cfg(feature = "tun")]
        self.nic.set_dns_ips(ips).await;
        #[cfg(not(feature = "tun"))]
        let _ = ips;
    }

    pub(crate) async fn notified(&self) {
        #[cfg(feature = "tun")]
        self.nic.notified().await;
        #[cfg(not(feature = "tun"))]
        std::future::pending::<()>().await;
    }
}

pub(crate) struct NativeInstanceRuntimeHost {
    global_ctx: ArcGlobalCtx,
    operation: Arc<Mutex<()>>,
    cancel: CancellationToken,
    event_journal: EventJournal,
    tun: NativeTunRuntime,
    #[cfg(feature = "magic-dns")]
    dns: Arc<Mutex<Option<crate::dns::node::DnsNode>>>,
    #[cfg(all(feature = "magic-dns", feature = "management"))]
    dns_reconcile_task: Mutex<Option<tokio_util::task::AbortOnDropHandle<()>>>,
    executor: Option<Arc<NativeInstanceExecutor>>,
}

impl NativeInstanceRuntimeHost {
    #[cfg(test)]
    pub(crate) fn new(
        global_ctx: ArcGlobalCtx,
        #[cfg(feature = "tun")] shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
    ) -> Arc<Self> {
        Self::new_with_executor(
            global_ctx,
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry,
            None,
        )
    }

    pub(super) fn new_with_executor(
        global_ctx: ArcGlobalCtx,
        #[cfg(feature = "tun")] shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
        executor: Option<Arc<NativeInstanceExecutor>>,
    ) -> Arc<Self> {
        let cancel = CancellationToken::new();
        let tun = NativeTunRuntime::new(
            global_ctx.clone(),
            cancel.clone(),
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry,
        );
        let event_journal = EventJournal::new(&global_ctx);
        Arc::new(Self {
            global_ctx,
            event_journal,
            operation: Arc::new(Mutex::new(())),
            cancel,
            tun,
            #[cfg(feature = "magic-dns")]
            dns: Arc::new(Mutex::new(None)),
            #[cfg(all(feature = "magic-dns", feature = "management"))]
            dns_reconcile_task: Mutex::new(None),
            executor,
        })
    }

    #[cfg(feature = "magic-dns")]
    async fn reconcile_dns_state(
        dns: &Mutex<Option<crate::dns::node::DnsNode>>,
        global_ctx: &ArcGlobalCtx,
        packet_plane: &Arc<CorePacketPlane>,
        tun: DnsTunHandle,
    ) {
        let mut dns = dns.lock().await;
        let disabled = global_ctx.config.get_dns().is_some_and(|dns| dns.disabled);
        match (disabled, dns.is_some()) {
            (false, false) => {
                let mut node =
                    crate::dns::node::DnsNode::new(packet_plane.clone(), global_ctx.clone(), tun);
                node.start();
                *dns = Some(node);
            }
            (true, true) => Self::stop_dns_node(&mut dns).await,
            _ => {}
        }
    }

    #[cfg(feature = "magic-dns")]
    async fn stop_dns_node(dns: &mut Option<crate::dns::node::DnsNode>) {
        if let Some(mut node) = dns.take()
            && let Err(error) = node.stop().await
        {
            tracing::error!(?error, "failed to stop DnsNode");
        }
    }

    async fn prepare_runtime(
        &self,
        packet_plane: Arc<CorePacketPlane>,
    ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
        self.event_journal.start(self.cancel.clone()).await;
        self.tun.prepare(packet_plane.clone()).await?;
        #[cfg(feature = "magic-dns")]
        {
            Self::reconcile_dns_state(
                &self.dns,
                &self.global_ctx,
                &packet_plane,
                self.tun.dns_handle(),
            )
            .await;
            #[cfg(feature = "management")]
            {
                let mut subscriber = self.global_ctx.subscribe();
                let cancel = self.cancel.clone();
                let dns = self.dns.clone();
                let global_ctx = self.global_ctx.clone();
                let packet_plane = packet_plane.clone();
                let tun = self.tun.dns_handle();
                let task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            event = subscriber.recv() => match event {
                                Ok(crate::common::global_ctx::GlobalCtxEvent::ConfigPatched(patch))
                                    if patch.dns.is_some() =>
                                {
                                    Self::reconcile_dns_state(
                                        &dns,
                                        &global_ctx,
                                        &packet_plane,
                                        tun.clone(),
                                    )
                                    .await;
                                }
                                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                            }
                        }
                    }
                });
                self.dns_reconcile_task
                    .lock()
                    .await
                    .replace(tokio_util::task::AbortOnDropHandle::new(task));
            }
        }
        Ok(Some(
            self.tun.dhcp_host(self.operation.clone(), packet_plane),
        ))
    }

    async fn shutdown_runtime(&self) {
        self.cancel.cancel();
        let _operation = self.operation.lock().await;
        #[cfg(all(feature = "magic-dns", feature = "management"))]
        if let Some(task) = self.dns_reconcile_task.lock().await.take() {
            let _ = task.await;
        }
        #[cfg(feature = "magic-dns")]
        {
            let mut dns = self.dns.lock().await;
            Self::stop_dns_node(&mut dns).await;
        }
        self.event_journal.stop().await;
        self.tun.shutdown().await;
    }

    fn request_runtime_shutdown(&self) {
        self.cancel.cancel();
    }

    fn management_events_snapshot(&self) -> Vec<String> {
        self.event_journal.events()
    }

    #[cfg(feature = "web-client")]
    fn synchronize_global_ctx_config(
        &self,
        patch: &crate::proto::api::config::InstanceConfigPatch,
        config: &CoreInstanceRuntimeConfig,
    ) {
        if patch.hostname.is_some() {
            self.global_ctx.set_hostname(
                config
                    .peer
                    .runtime
                    .core
                    .node
                    .hostname
                    .clone()
                    .unwrap_or_default(),
            );
        }
        if patch.ipv4.is_some() && !config.services.dhcp_ipv4 {
            self.global_ctx
                .set_ipv4(crate::common::global_ctx::GlobalCtx::runtime_ipv4(
                    &config.peer,
                ));
        }
        if patch.ipv6.is_some() && !config.services.dhcp_ipv6 {
            self.global_ctx
                .set_ipv6(crate::common::global_ctx::GlobalCtx::runtime_ipv6(
                    &config.peer,
                ));
        }
        if patch.disable_relay_data.is_some() || patch.prefer_peer_relay.is_some() {
            self.global_ctx.set_flags(config.peer.flags.clone());
        }
        if patch.dns.is_some() {
            self.global_ctx
                .config
                .set_dns(Some(config.peer.dns.clone()));
        }
    }

    pub(crate) fn subscribe_event(&self) -> crate::common::global_ctx::EventBusSubscriber {
        self.global_ctx.subscribe()
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) fn tun_enabled(&self) -> bool {
        !self.global_ctx.get_flags().no_tun
    }

    fn attach_runtime_tun_fd(&self, fd: i32) -> anyhow::Result<()> {
        self.tun.attach_fd(fd)
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn attach_mobile_tun_fd(
        &self,
        fd: i32,
        replace_tun_fd: bool,
        claims: Option<crate::instance::shared_virtual_nic::SharedIfConfigClaims>,
    ) -> anyhow::Result<()> {
        self.tun.attach_mobile_fd(fd, replace_tun_fd, claims).await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn mobile_tun_claims(
        &self,
        packet_plane: &CorePacketPlane,
    ) -> (
        crate::instance::shared_virtual_nic::SharedIfConfigClaims,
        Option<crate::instance::shared_virtual_nic::SharedIfConfigClaims>,
        crate::instance::factory::mobile_tun::MobileDnsClaims,
    ) {
        #[cfg(feature = "magic-dns")]
        let dns = {
            let cfg = self.global_ctx.config.get_dns().unwrap_or_default();
            if cfg.disabled {
                Default::default()
            } else {
                let mut route_ips = std::collections::BTreeSet::new();
                let mut server_ips = Vec::new();
                for endpoint in cfg.addresses.iter().flat_map(|addr| addr.endpoints()) {
                    let ip = endpoint.ip();
                    if ip.is_unspecified() {
                        continue;
                    }
                    route_ips.insert(ip);
                    if endpoint.port() == Some(53) && !server_ips.contains(&ip) {
                        server_ips.push(ip);
                    }
                }
                let search_domains: Vec<String> = (!cfg.domain.is_root())
                    .then(|| cfg.domain.to_string().trim_end_matches('.').to_owned())
                    .into_iter()
                    .collect();
                let mut match_domains = search_domains.clone();
                for zone in &cfg.zones {
                    if !zone.origin.is_root() {
                        let domain = zone.origin.to_string().trim_end_matches('.').to_owned();
                        if !match_domains.contains(&domain) {
                            match_domains.push(domain);
                        }
                    }
                }
                crate::instance::factory::mobile_tun::MobileDnsClaims {
                    route_ips,
                    server_ips,
                    search_domains,
                    match_domains,
                }
            }
        };
        #[cfg(not(feature = "magic-dns"))]
        let dns = Default::default();
        (
            crate::instance::virtual_nic::NicCtx::mobile_tun_claims(&self.global_ctx, packet_plane)
                .await,
            self.tun.current_mobile_tun_claims().await,
            dns,
        )
    }

    fn install_packet_receiver(&self, receiver: HostPacketReceiver) -> anyhow::Result<()> {
        self.tun.install_packet_receiver(receiver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{
        config::TomlConfig,
        global_ctx::{GlobalCtx, GlobalCtxEvent},
    };

    fn runtime_host(global_ctx: ArcGlobalCtx) -> Arc<NativeInstanceRuntimeHost> {
        NativeInstanceRuntimeHost::new(
            global_ctx,
            #[cfg(feature = "tun")]
            Arc::new(tokio::sync::Mutex::new(
                crate::instance::shared_virtual_nic::SharedVirtualNicRegistry::new(),
            )),
        )
    }

    #[cfg(feature = "web-client")]
    fn runtime_config(config: &TomlConfig) -> CoreInstanceRuntimeConfig {
        let normalized = easytier_core::instance::CoreInstanceConfig::from_toml(config).unwrap();
        CoreInstanceRuntimeConfig {
            services: normalized.connectivity.runtime,
            peer: Arc::new(normalized.peer.snapshot),
        }
    }

    #[test]
    fn runtime_host_owns_event_subscription_context() {
        let global_ctx = Arc::new(GlobalCtx::new(TomlConfig::default()));
        let runtime_host = runtime_host(global_ctx.clone());
        let mut events = runtime_host.subscribe_event();

        global_ctx.issue_event(GlobalCtxEvent::CredentialChanged);

        assert_eq!(
            events.try_recv().unwrap(),
            GlobalCtxEvent::CredentialChanged
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn runtime_host_synchronizes_normalized_config_without_management() {
        use easytier_core::{config::toml::ConfigLoader as _, instance::InstanceRuntimeHost as _};

        let config = TomlConfig::default();
        config.set_hostname(Some("before".to_owned()));
        config.set_ipv4(Some("10.20.0.1/24".parse().unwrap()));
        config.set_ipv6(Some("fd00::1/64".parse().unwrap()));
        let global_ctx = Arc::new(GlobalCtx::new(config.clone()));
        let runtime_host = runtime_host(global_ctx.clone());

        assert_eq!(global_ctx.get_hostname(), "before");
        assert_eq!(global_ctx.get_ipv4(), Some("10.20.0.1/24".parse().unwrap()));
        assert_eq!(global_ctx.get_ipv6(), Some("fd00::1/64".parse().unwrap()));
        assert!(!global_ctx.get_flags().disable_relay_data);
        assert!(!global_ctx.get_flags().prefer_peer_relay);

        config.set_hostname(Some("after".to_owned()));
        config.set_ipv4(Some("10.20.0.2/24".parse().unwrap()));
        config.set_ipv6(Some("fd00::2/64".parse().unwrap()));
        let mut flags = config.get_flags();
        flags.disable_relay_data = true;
        flags.prefer_peer_relay = true;
        config.set_flags(flags);
        runtime_host.synchronize_config(
            &crate::proto::api::config::InstanceConfigPatch {
                hostname: Some("ignored-raw-hostname".to_owned()),
                ipv4: Some("10.99.0.1/24".parse::<cidr::Ipv4Inet>().unwrap().into()),
                ipv6: Some("fd99::1/64".parse::<cidr::Ipv6Inet>().unwrap().into()),
                disable_relay_data: Some(false),
                prefer_peer_relay: Some(false),
                ..Default::default()
            },
            &runtime_config(&config),
        );

        assert_eq!(global_ctx.get_hostname(), "after");
        assert_eq!(global_ctx.get_ipv4(), Some("10.20.0.2/24".parse().unwrap()));
        assert_eq!(global_ctx.get_ipv6(), Some("fd00::2/64".parse().unwrap()));
        assert!(global_ctx.get_flags().disable_relay_data);
        assert!(global_ctx.get_flags().prefer_peer_relay);
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn runtime_host_preserves_dhcp_ipv4_during_config_synchronization() {
        use easytier_core::{config::toml::ConfigLoader as _, instance::InstanceRuntimeHost as _};

        let config = TomlConfig::default();
        config.set_dhcp(true);
        let global_ctx = Arc::new(GlobalCtx::new(config.clone()));
        let runtime_host = runtime_host(global_ctx.clone());
        let lease = "10.20.0.7/24".parse().unwrap();
        global_ctx.set_ipv4(Some(lease));

        config.set_ipv4(None);
        runtime_host.synchronize_config(
            &crate::proto::api::config::InstanceConfigPatch {
                ipv4: Some("10.99.0.1/24".parse::<cidr::Ipv4Inet>().unwrap().into()),
                ..Default::default()
            },
            &runtime_config(&config),
        );

        assert_eq!(global_ctx.get_ipv4(), Some(lease));
    }
}
