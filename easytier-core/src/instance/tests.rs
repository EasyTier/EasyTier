use async_trait::async_trait;

use super::*;
use crate::{
    config::toml::ConfigLoader as _,
    listener::transport::TransportListenerConfig,
    socket::{
        SocketContext, SocketListener,
        udp::{UdpSessionAcceptKind, UdpSessionProtocol},
    },
};

struct TestServerProtocol;

#[async_trait]
impl ServerProtocolUpgrader<()> for TestServerProtocol {
    fn supports_scheme(&self, scheme: &str) -> bool {
        matches!(scheme, "ws" | "wss" | "wg" | "quic" | "faketcp" | "unix")
    }

    async fn upgrade_tcp(
        &self,
        _socket: (),
        _local_url: Url,
    ) -> anyhow::Result<crate::connectivity::protocol::ServerProtocolUpgrade> {
        unreachable!()
    }

    async fn upgrade_udp(
        &self,
        _session: crate::socket::udp::UdpSession,
        _local_url: Url,
        _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
    ) -> anyhow::Result<crate::connectivity::protocol::ServerProtocolUpgrade> {
        unreachable!()
    }

    async fn upgrade_byte_stream(
        &self,
        _socket: (),
        _local_url: Url,
        _remote_url: Option<Url>,
    ) -> anyhow::Result<crate::connectivity::protocol::ServerProtocolUpgrade> {
        unreachable!()
    }
}

struct TestExternalListenerFactory;

impl ExternalListenerFactory<()> for TestExternalListenerFactory {
    fn supports_scheme(&self, scheme: &str) -> bool {
        matches!(scheme, "faketcp" | "unix")
    }

    fn create(&self, _request: ExternalListenerRequest) -> Box<dyn SocketListener<Accepted = ()>> {
        unreachable!()
    }
}

#[test]
fn core_plans_transport_and_external_listener_capabilities() {
    let self_id = uuid::Uuid::new_v4();
    let config = ListenerRuntimeConfig::new(
        [
            "tcp://127.0.0.1:1",
            "udp://127.0.0.1:2",
            "ws://127.0.0.1:3",
            "wg://127.0.0.1:4",
            "quic://127.0.0.1:5",
            "faketcp://127.0.0.1:6",
            "unix:///tmp/easytier-test",
            "http://127.0.0.1:7",
        ]
        .into_iter()
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .unwrap(),
        false,
        SocketContext::default().with_socket_mark(Some(7)),
    );

    let plan = prepare_listener_plan::<(), ()>(
        Some(&config),
        self_id,
        Some(&TestServerProtocol),
        Some(&TestExternalListenerFactory),
    )
    .unwrap();

    assert_eq!(plan.transports.len(), 6);
    assert_eq!(plan.external.len(), 2);
    assert_eq!(plan.failures.len(), 1);
    assert_eq!(
        plan.transports[0].url(),
        &crate::listener::plan::ring_listener_url(self_id)
    );
    assert!(matches!(
        &plan.transports[4],
        TransportListenerConfig::Udp {
            accept_kind: UdpSessionAcceptKind::Classified(UdpSessionProtocol::WireGuard),
            ..
        }
    ));
    assert!(matches!(
        &plan.transports[5],
        TransportListenerConfig::Udp {
            accept_kind: UdpSessionAcceptKind::Classified(UdpSessionProtocol::Quic),
            ..
        }
    ));
    assert_eq!(plan.external[0].0.url.scheme(), "faketcp");
    assert_eq!(plan.external[0].1.socket_mark, Some(7));
}

#[test]
fn unavailable_listener_reports_what_the_host_needs() {
    struct UnavailableFactory;

    impl ExternalListenerFactory<()> for UnavailableFactory {
        fn supports_scheme(&self, _scheme: &str) -> bool {
            false
        }

        fn unavailable_reason(&self, scheme: &str) -> Option<String> {
            (scheme == "faketcp").then(|| "install the driver".to_owned())
        }

        fn create(
            &self,
            _request: ExternalListenerRequest,
        ) -> Box<dyn SocketListener<Accepted = ()>> {
            unreachable!()
        }
    }

    let config = ListenerRuntimeConfig::new(
        vec![
            "tcp://127.0.0.1:11010".parse().unwrap(),
            "faketcp://127.0.0.1:11013".parse().unwrap(),
        ],
        false,
        SocketContext::default(),
    );

    let plan = prepare_listener_plan::<(), ()>(
        Some(&config),
        uuid::Uuid::new_v4(),
        Some(&TestServerProtocol),
        Some(&UnavailableFactory),
    )
    .unwrap();

    assert_eq!(plan.transports.len(), 2);
    assert!(plan.external.is_empty());
    assert_eq!(plan.failures.len(), 1);
    assert_eq!(plan.failures[0].message, "install the driver");
}

#[test]
fn unsupported_protocol_listener_becomes_a_plan_failure() {
    let config = ListenerRuntimeConfig::new(
        vec!["wg://127.0.0.1:11011".parse().unwrap()],
        false,
        SocketContext::default(),
    );

    let plan =
        prepare_listener_plan::<(), ()>(Some(&config), uuid::Uuid::new_v4(), None, None).unwrap();

    assert_eq!(plan.transports.len(), 1);
    assert!(plan.external.is_empty());
    assert_eq!(plan.failures.len(), 1);
}

#[test]
fn raw_unix_listener_does_not_require_a_server_protocol() {
    let config = ListenerRuntimeConfig::new(
        vec!["unix:///tmp/easytier-test".parse().unwrap()],
        false,
        SocketContext::default(),
    );

    let plan = prepare_listener_plan::<(), ()>(
        Some(&config),
        uuid::Uuid::new_v4(),
        None,
        Some(&TestExternalListenerFactory),
    )
    .unwrap();

    assert_eq!(plan.transports.len(), 1);
    assert_eq!(plan.external.len(), 1);
    assert!(plan.failures.is_empty());
    assert_eq!(plan.external[0].0.url.scheme(), "unix");
}

#[test]
fn core_instance_config_round_trips_as_normalized_json() {
    let mut core = crate::config::CoreConfig::default();
    core.peer_policy.encryption_required = false;
    core.peer_policy.p2p_enabled = false;
    let peer = crate::peers::peer_manager::PortablePeerManagerConfig::new(
        crate::config::peers::PeerRuntimeConfig {
            core,
            network_identity: crate::config::NetworkIdentity {
                network_name: "default".to_owned(),
                network_secret: Some("test".to_owned()),
                network_secret_digest: None,
            },
            stun_info: crate::proto::common::StunInfo::default(),
            feature_flags: crate::proto::common::PeerFeatureFlag::default(),
            secure_mode: None,
            host_routing: crate::config::peers::HostRoutingPolicy::default(),
        },
    );
    let config = CoreInstanceConfig {
        instance_name: String::new(),
        peer,
        connectivity: CoreConnectivityConfig::default(),
        vpn_portal: None,
        managed_credentials: Vec::new(),
    };

    let mut config = config;
    config.connectivity.direct.testing = true;
    let encoded = serde_json::to_value(&config).unwrap();
    assert!(encoded["connectivity"]["direct"].get("testing").is_none());
    let decoded: CoreInstanceConfig = serde_json::from_value(encoded.clone()).unwrap();

    assert!(!decoded.connectivity.direct.testing);
    assert!(decoded.connectivity.startup_plan.gateway);
    assert_eq!(
        decoded.connectivity.startup_plan.connectivity,
        CoreConnectivityMode::Full
    );
    assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);

    let mut legacy = encoded;
    legacy.as_object_mut().unwrap().remove("instance_name");
    let decoded: CoreInstanceConfig = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.instance_name, "default");
}

#[test]
fn wasi_create_config_uses_shared_toml() {
    let fixture = include_bytes!("../../testdata/wasi_core_instance_create.json");
    let mut create =
        serde_json::from_slice::<crate::wasi::schema::WasiCoreInstanceCreateConfig>(fixture)
            .unwrap();
    create.validate().unwrap();
    let config = create.parse_config().unwrap();
    let normalized = CoreInstanceConfig::from_toml(&config).unwrap();

    assert_eq!(
        normalized.peer.snapshot.runtime.core.node.instance_id,
        Some(*config.get_id().as_bytes())
    );
    assert!(normalized.peer.snapshot.flags.disable_p2p);
    create.version += 1;
    assert!(create.validate().is_err());
}

#[test]
fn acl_config_rejects_invalid_whitelist() {
    let config = crate::config::peers::AclRuleConfig {
        tcp_whitelist: vec!["9000-8000".to_owned()],
        ..Default::default()
    };

    let error = config.build().unwrap_err();

    assert!(error.to_string().contains("Start port must be <= end port"));
}

pub(super) mod portable_runtime {
    use std::{
        net::{IpAddr, Ipv6Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use tokio::sync::Notify;
    use tokio_util::task::AbortOnDropHandle;

    #[cfg(feature = "proxy-packet")]
    use std::sync::Mutex as StdMutex;

    use super::*;
    use crate::{
        config::peers::{HostRoutingPolicy, PeerRuntimeConfig},
        config::runtime::CoreInstanceRuntimeConfig,
        config::{
            CoreConfig, IpPrefix, NetworkIdentity, ProxyNetworkConfig, gateway::PortForwardConfig,
        },
        connectivity::manual::{ManualConnectorHost, ManualInterfaceAddrs},
        gateway::proxy::wrapped_transport::{
            WrappedTransportEngine, WrappedTransportEngineStart, WrappedTransportEngines,
            WrappedTransportRole,
        },
        host::testkit::{TestDns, TestHost, TestTcpSocket},
        listener::transport::AcceptedTransport,
        peers::peer_manager::PortablePeerManagerConfig,
        proto::{common::StunInfo, peer_rpc::GetIpListResponse},
        socket::{SocketContext, udp::PreferredIpv6Source},
    };

    #[cfg(feature = "proxy-packet")]
    use crate::gateway::proxy::wrapped_transport::WrappedTransportKind;

    #[async_trait]
    impl ManualConnectorHost for TestHost {
        async fn local_addr_for_remote(
            &self,
            remote_addr: SocketAddr,
            _context: SocketContext,
        ) -> anyhow::Result<SocketAddr> {
            Ok(match remote_addr {
                SocketAddr::V4(_) => "127.0.0.1:0".parse().unwrap(),
                SocketAddr::V6(_) => "[::1]:0".parse().unwrap(),
            })
        }

        async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
            Ok(ManualInterfaceAddrs {
                interface_ipv4s: vec![],
                interface_ipv6s: vec![],
                public_ipv6: None,
            })
        }
    }

    #[async_trait]
    impl DirectConnectorHost for TestHost {
        async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
            GetIpListResponse::default()
        }

        fn mapped_listeners(&self) -> Vec<Url> {
            Vec::new()
        }

        fn is_local_ip(&self, _ip: &IpAddr) -> bool {
            false
        }

        async fn preferred_ipv6_source(
            &self,
            _ip: Ipv6Addr,
            _context: SocketContext,
        ) -> Option<PreferredIpv6Source> {
            None
        }
    }

    fn test_config(network_name: &str) -> CoreInstanceConfig {
        let mut core = CoreConfig::default();
        core.node.network_name = network_name.to_owned();
        core.peer_policy.encryption_required = false;
        let peer = PortablePeerManagerConfig::new(PeerRuntimeConfig {
            core,
            network_identity: NetworkIdentity {
                network_name: network_name.to_owned(),
                network_secret: Some(String::new()),
                network_secret_digest: None,
            },
            stun_info: StunInfo::default(),
            feature_flags: Default::default(),
            secure_mode: None,
            host_routing: HostRoutingPolicy::default(),
        });
        let connectivity = CoreConnectivityConfig::default();
        CoreInstanceConfig {
            instance_name: network_name.to_owned(),
            peer,
            connectivity,
            vpn_portal: None,
            managed_credentials: Vec::new(),
        }
    }
    #[cfg(feature = "vpn-portal")]
    fn portal_test_config(network_name: &str) -> CoreInstanceConfig {
        let mut config = test_config(network_name);
        config.peer.snapshot.runtime.network_identity.network_secret =
            Some("portal-network-secret".to_owned());
        config.peer.snapshot.runtime.core.routes.ipv4 = Some(IpPrefix {
            address: "10.82.0.1".parse().unwrap(),
            prefix_len: 24,
        });
        config.vpn_portal = Some(crate::gateway::vpn_portal::PortalRuntimeConfig {
            clients: vec![crate::gateway::vpn_portal::PortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.82.0.2/24".parse().unwrap(),
                groups: Vec::new(),
            }],
        });
        config
    }

    fn runtime_snapshot(config: &CoreInstanceConfig) -> CoreInstanceRuntimeConfig {
        CoreInstanceRuntimeConfig {
            services: config.connectivity.runtime.clone(),
            peer: Arc::new(config.peer.snapshot.clone()),
        }
    }

    fn proxy_network(real: &str, mapped: Option<&str>) -> ProxyNetworkConfig {
        fn prefix(value: &str) -> IpPrefix {
            let (address, prefix_len) = value.split_once('/').unwrap();
            IpPrefix {
                address: address.parse().unwrap(),
                prefix_len: prefix_len.parse().unwrap(),
            }
        }

        ProxyNetworkConfig {
            real: prefix(real),
            mapped: mapped.map(prefix),
        }
    }

    fn adapters(
        external_listener_factory: Option<
            Arc<dyn ExternalListenerFactory<AcceptedTransport<TestTcpSocket>>>,
        >,
        packet_sink: Arc<dyn PacketSink>,
    ) -> CoreHostAdapters<TestHost> {
        adapters_with_process_runtime(
            external_listener_factory,
            packet_sink,
            CoreProcessRuntime::new(),
        )
    }

    fn adapters_with_process_runtime(
        external_listener_factory: Option<
            Arc<dyn ExternalListenerFactory<AcceptedTransport<TestTcpSocket>>>,
        >,
        packet_sink: Arc<dyn PacketSink>,
        process_runtime: Arc<CoreProcessRuntime>,
    ) -> CoreHostAdapters<TestHost> {
        adapters_with_host_and_process_runtime(
            Arc::new(TestHost::default()),
            external_listener_factory,
            packet_sink,
            process_runtime,
        )
    }

    #[cfg(any(feature = "proxy-packet", feature = "proxy-smoltcp-stack"))]
    fn adapters_with_host(
        host: Arc<TestHost>,
        external_listener_factory: Option<
            Arc<dyn ExternalListenerFactory<AcceptedTransport<TestTcpSocket>>>,
        >,
        packet_sink: Arc<dyn PacketSink>,
    ) -> CoreHostAdapters<TestHost> {
        adapters_with_host_and_process_runtime(
            host,
            external_listener_factory,
            packet_sink,
            CoreProcessRuntime::new(),
        )
    }

    fn adapters_with_host_and_process_runtime(
        host: Arc<TestHost>,
        external_listener_factory: Option<
            Arc<dyn ExternalListenerFactory<AcceptedTransport<TestTcpSocket>>>,
        >,
        packet_sink: Arc<dyn PacketSink>,
        process_runtime: Arc<CoreProcessRuntime>,
    ) -> CoreHostAdapters<TestHost> {
        let dns = Arc::new(TestDns);
        let mut adapters = CoreHostAdapters::new(host, dns, packet_sink, process_runtime);
        adapters.external_listener_factory = external_listener_factory;
        adapters
    }

    fn build_with_engines(
        config: CoreInstanceConfig,
        engines: WrappedTransportEngines,
    ) -> anyhow::Result<Arc<CoreInstance<TestHost>>> {
        build_with_engines_and_listener(config, engines, None)
    }

    fn build_with_engines_and_listener(
        config: CoreInstanceConfig,
        engines: WrappedTransportEngines,
        external_listener_factory: Option<
            Arc<dyn ExternalListenerFactory<AcceptedTransport<TestTcpSocket>>>,
        >,
    ) -> anyhow::Result<Arc<CoreInstance<TestHost>>> {
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters(external_listener_factory, Arc::new(packet_sink));
        adapters.wrapped_transports = engines;
        CoreInstance::new(config, adapters)
    }

    pub(in crate::instance) fn build_instance(
        config: CoreInstanceConfig,
    ) -> anyhow::Result<Arc<CoreInstance<TestHost>>> {
        build_with_engines(config, WrappedTransportEngines::default())
    }

    #[cfg(feature = "derp")]
    pub(in crate::instance) fn derp_config() -> CoreInstanceConfig {
        let mut config = test_config("derp-runtime");
        let peer = &mut config.peer.snapshot;
        peer.runtime.network_identity =
            NetworkIdentity::new("derp-runtime".into(), "test shared 12345678".into());
        peer.runtime.secure_mode = Some(
            crate::config::normalize_secure_mode_config(crate::proto::common::SecureModeConfig {
                enabled: true,
                ..Default::default()
            })
            .unwrap(),
        );
        peer.pinned_peers = vec![("derp://127.0.0.1:443".parse().unwrap(), None)];
        if cfg!(feature = "chacha20") {
            peer.flags.encryption_algorithm = "chacha20".into();
        }
        config
    }

    #[cfg(feature = "derp")]
    #[tokio::test]
    async fn derp_runtime_preserves_the_live_peer_on_unchanged_or_invalid_updates() {
        let instance = build_instance(derp_config()).unwrap();
        instance.start().await.unwrap();
        let overlay = instance.peer_manager.list_peer_snapshots().await[0].peer_id;
        let current = instance.runtime_config.snapshot();
        let mut changed_secret = current.as_ref().clone();
        Arc::make_mut(&mut changed_secret.peer)
            .runtime
            .network_identity
            .network_secret = Some("another shared 12345678".into());
        for invalid in [changed_secret] {
            instance.update_runtime_config(invalid).await.unwrap_err();
            assert!(Arc::ptr_eq(&current, &instance.runtime_config.snapshot()));
            assert!(instance.peer_manager.has_directly_connected_conn(overlay));
        }
        instance
            .update_runtime_config(current.as_ref().clone())
            .await
            .unwrap();
        assert!(instance.peer_manager.has_directly_connected_conn(overlay));
        instance.stop().await;
        assert!(!instance.peer_manager.has_directly_connected_conn(overlay));
    }

    #[cfg(feature = "derp")]
    #[tokio::test]
    async fn derp_cannot_hot_enable_secure_mode_on_a_plain_instance() {
        let mut config = derp_config();
        let secure = runtime_snapshot(&config);
        config.peer.snapshot.runtime.secure_mode = None;
        config.peer.snapshot.pinned_peers.clear();
        let instance = build_instance(config).unwrap();
        instance.start().await.unwrap();
        let error = instance.update_runtime_config(secure).await.unwrap_err();
        assert!(error.to_string().contains("restart"));
        assert!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .pinned_peers
                .is_empty()
        );
        assert!(instance.peer_manager.list_peer_snapshots().await.is_empty());
        instance.stop().await;
    }

    #[cfg(feature = "management")]
    struct RecordingConfigPatchPersistence {
        writes: std::sync::Mutex<Vec<String>>,
        fail: AtomicBool,
    }

    #[cfg(feature = "management")]
    #[async_trait]
    impl crate::management::ConfigPatchPersistence for RecordingConfigPatchPersistence {
        async fn persist(
            &self,
            _instance_id: uuid::Uuid,
            config: &TomlConfig,
        ) -> anyhow::Result<()> {
            if self.fail.load(Ordering::Relaxed) {
                anyhow::bail!("injected config persistence failure");
            }
            self.writes.lock().unwrap().push(config.dump());
            Ok(())
        }
    }

    #[cfg(feature = "vpn-portal")]
    struct RejectingPortalHost;

    #[cfg(feature = "vpn-portal")]
    #[async_trait]
    impl crate::gateway::vpn_portal::PortalHost for RejectingPortalHost {
        async fn start_listeners(
            &self,
        ) -> anyhow::Result<Vec<crate::gateway::vpn_portal::PortalListener>> {
            anyhow::bail!("injected portal start failure")
        }

        fn name(&self) -> String {
            "rejecting-test-portal".to_owned()
        }

        fn render_client_config(
            &self,
            _plan: &crate::gateway::vpn_portal::PortalClientConfigPlan,
        ) -> String {
            String::new()
        }

        async fn update_clients(
            &self,
            _clients: &[crate::gateway::vpn_portal::PortalClientConfig],
        ) -> anyhow::Result<()> {
            anyhow::bail!("injected portal update failure")
        }
    }
    #[cfg(feature = "vpn-portal")]
    #[tokio::test]
    async fn runtime_update_rejects_portal_client_address_conflict() {
        let instance = build_instance(portal_test_config("portal-runtime-update")).unwrap();
        let before = instance.runtime_config.snapshot();
        let mut conflicting = before.as_ref().clone();
        Arc::make_mut(&mut conflicting.peer)
            .runtime
            .core
            .routes
            .ipv4 = Some(IpPrefix {
            address: "10.82.0.2".parse().unwrap(),
            prefix_len: 24,
        });

        let error = instance
            .update_runtime_config(conflicting)
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("unusable virtual IP"),
            "unexpected runtime update error: {error:#}"
        );
        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .routes
                .ipv4,
            before.peer.runtime.core.routes.ipv4
        );
        instance.peer_manager.clear_resources().await;
    }
    #[cfg(feature = "vpn-portal")]
    #[tokio::test]
    async fn runtime_update_allows_removing_portal_client_acl_group() {
        let mut config = portal_test_config("portal-acl-group-removal");
        config.vpn_portal.as_mut().unwrap().clients[0].groups = vec!["ops".to_owned()];
        config.peer.snapshot.acl_group_declarations =
            vec![crate::config::peers::PeerGroupIdentity {
                group_name: "ops".to_owned(),
                group_secret: "ops-secret".to_owned(),
            }];
        let instance = build_instance(config).unwrap();
        let mut updated = instance.runtime_config.snapshot().as_ref().clone();
        Arc::make_mut(&mut updated.peer)
            .acl_group_declarations
            .clear();

        instance.update_runtime_config(updated).await.unwrap();

        assert!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .acl_group_declarations
                .is_empty()
        );
        instance.peer_manager.clear_resources().await;
    }

    #[cfg(feature = "dhcp-ipv4")]
    #[tokio::test]
    async fn runtime_update_preserves_dhcp_owned_ipv4() {
        let mut initial = test_config("dhcp-runtime-update");
        initial.connectivity.runtime.dhcp_ipv4 = true;
        let instance = build_instance(initial).unwrap();
        let lease = IpPrefix {
            address: "10.126.126.7".parse().unwrap(),
            prefix_len: 24,
        };
        instance.runtime_config.update_peer_with(|peer| {
            peer.runtime.core.routes.ipv4 = Some(lease.clone());
        });

        let mut replacement = test_config("dhcp-runtime-update");
        replacement.connectivity.runtime.dhcp_ipv4 = true;
        instance
            .update_runtime_config(runtime_snapshot(&replacement))
            .await
            .unwrap();

        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .routes
                .ipv4,
            Some(lease)
        );

        let static_replacement = test_config("dhcp-runtime-update");
        instance
            .update_runtime_config(runtime_snapshot(&static_replacement))
            .await
            .unwrap();
        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .routes
                .ipv4,
            None
        );
    }

    #[cfg(feature = "dhcp-ipv6")]
    #[tokio::test]
    async fn runtime_update_preserves_dhcp_owned_ipv6() {
        let mut initial = test_config("dhcp-runtime-update");
        initial.connectivity.runtime.dhcp_ipv6 = true;
        let instance = build_instance(initial).unwrap();
        let lease = IpPrefix {
            address: "fd12::7".parse().unwrap(),
            prefix_len: 64,
        };
        instance.runtime_config.update_peer_with(|peer| {
            peer.runtime.core.routes.ipv6 = Some(lease.clone());
        });

        let mut replacement = test_config("dhcp-runtime-update");
        replacement.connectivity.runtime.dhcp_ipv6 = true;
        instance
            .update_runtime_config(runtime_snapshot(&replacement))
            .await
            .unwrap();

        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .routes
                .ipv6,
            Some(lease)
        );

        let static_replacement = test_config("dhcp-runtime-update");
        instance
            .update_runtime_config(runtime_snapshot(&static_replacement))
            .await
            .unwrap();
        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .routes
                .ipv6,
            None
        );
    }

    #[tokio::test]
    async fn core_instance_is_a_direct_managed_record() {
        let instance = build_instance(test_config("managed-directly")).unwrap();

        assert_eq!(instance.instance_name(), "managed-directly");
        assert_eq!(
            instance.instance_id(),
            crate::instance::manager::ManagedInstance::instance_id(instance.as_ref())
        );
    }

    #[tokio::test]
    async fn instance_start_ignores_configured_peer_id() {
        let mut config = test_config("fresh-peer-id");
        let instance_id = uuid::Uuid::from_bytes([7; 16]);
        config.peer.snapshot.runtime.core.node.instance_id = Some(*instance_id.as_bytes());
        config.peer.snapshot.runtime.core.node.peer_id = Some(0);

        let instance = build_instance(config).unwrap();
        let generated_peer_id = instance.peer_id();

        assert_eq!(instance.instance_id(), instance_id);
        assert_ne!(generated_peer_id, 0);
        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .node
                .peer_id,
            Some(generated_peer_id)
        );
    }

    #[cfg(all(feature = "proxy-packet", feature = "management"))]
    #[tokio::test]
    async fn process_management_rpc_resolves_and_calls_core_instance_directly() {
        use crate::{
            config::toml::TomlConfig,
            instance::manager::{InstanceFactory, InstanceManager},
            management::InstanceManagementRpc,
        };
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
        use easytier_proto::{
            api::config::{ConfigRpc, GetConfigRequest, InstanceConfigPatch, PatchConfigRequest},
            api::instance::{
                PeerManageRpc, ShowNodeInfoRequest,
                instance_identifier::{InstanceSelector, Selector},
            },
            api::manage::{ManagedCredentialConfig, ManagedCredentialSet},
            rpc_types::controller::BaseController,
        };

        struct ManagementTestFactory;

        impl InstanceFactory for ManagementTestFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                let mut adapters = adapters(None, Arc::new(packet_sink));
                adapters.config.force_exit_node = true;
                adapters.config.public_ipv6_provider_supported = true;
                adapters.config.easytier_version = "host-version".to_owned();
                CoreInstance::from_toml(config, adapters)
            }
        }

        let manager = Arc::new(InstanceManager::new(ManagementTestFactory, None));
        let config = TomlConfig::new_from_str(
            r#"
instance_name = "managed-by-name"
hostname = "core-owned-config"

[network_identity]
network_name = "managed-network"
network_secret = "network-secret"
"#,
        )
        .unwrap();
        let instance = manager.create(config, ()).unwrap();
        instance.start().await.unwrap();
        let rpc = InstanceManagementRpc::<ManagementTestFactory>::new(manager);

        let response = rpc
            .show_node_info(
                BaseController::default(),
                ShowNodeInfoRequest {
                    instance: Some(easytier_proto::api::instance::InstanceIdentifier {
                        selector: Some(Selector::InstanceSelector(InstanceSelector {
                            name: Some("managed-by-name".to_owned()),
                        })),
                    }),
                },
            )
            .await
            .unwrap();

        let node = response.node_info.unwrap();
        assert_eq!(node.hostname, "core-owned-config");
        assert!(node.config.contains("instance_name = \"managed-by-name\""));

        let selector = || easytier_proto::api::instance::InstanceIdentifier {
            selector: Some(Selector::InstanceSelector(InstanceSelector {
                name: Some("managed-by-name".to_owned()),
            })),
        };
        rpc.patch_config(
            BaseController::default(),
            PatchConfigRequest {
                patch: Some(InstanceConfigPatch {
                    hostname: Some("patched-in-core".to_owned()),
                    dns: Some(easytier_proto::core_config::DnsConfigRaw {
                        domain: Some("saved.test".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                instance: Some(selector()),
            },
        )
        .await
        .unwrap();
        let response = rpc
            .get_config(
                BaseController::default(),
                GetConfigRequest {
                    instance: Some(selector()),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response.config.as_ref().unwrap().hostname.as_deref(),
            Some("patched-in-core")
        );
        assert_eq!(
            response.config.unwrap().dns.unwrap().domain.as_deref(),
            Some("saved.test")
        );
        assert!(response.toml_config.contains("saved.test"));

        let secret = BASE64_STANDARD.encode([9u8; 32]);
        rpc.patch_config(
            BaseController::default(),
            PatchConfigRequest {
                patch: Some(InstanceConfigPatch {
                    managed_credentials: Some(ManagedCredentialSet {
                        entries: vec![ManagedCredentialConfig {
                            credential_id: "pathless".to_owned(),
                            credential_secret: secret.clone(),
                            expiry_unix: i64::MAX,
                            ..Default::default()
                        }],
                    }),
                    ..Default::default()
                }),
                instance: Some(selector()),
            },
        )
        .await
        .unwrap();
        let response = rpc
            .get_config(
                BaseController::default(),
                GetConfigRequest {
                    instance: Some(selector()),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response.config.unwrap().managed_credentials,
            vec![ManagedCredentialConfig {
                credential_id: "pathless".to_owned(),
                credential_secret: secret,
                expiry_unix: i64::MAX,
                reusable: Some(true),
                ..Default::default()
            }]
        );
        let runtime = instance.runtime_config.snapshot();
        assert!(runtime.services.proxy.enable_exit_node);
        assert!(runtime.services.public_ipv6_provider.provider_supported);
        assert_eq!(runtime.peer.easytier_version, "host-version");
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn config_patch_rejects_instance_before_host_startup_is_complete() {
        let instance = build_instance(test_config("not-ready-for-patch")).unwrap();

        let error = crate::management::apply_config_patch(
            &instance,
            easytier_proto::api::config::InstanceConfigPatch {
                hostname: Some("too-early".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("instance is not ready"));
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn manual_route_patch_preserves_empty_mode_without_restart() {
        use easytier_proto::api::config::{ConfigPatchAction, InstanceConfigPatch, RoutePatch};

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let config = TomlConfig::new_from_str(
            "[network_identity]\nnetwork_name = 'manual-routes'\nnetwork_secret = 'secret'",
        )
        .unwrap();
        let instance =
            CoreInstance::from_toml(config, adapters(None, Arc::new(packet_sink))).unwrap();
        instance.start().await.unwrap();
        let peer_id = instance.peer_id();
        let persistence = RecordingConfigPatchPersistence {
            writes: std::sync::Mutex::new(Vec::new()),
            fail: AtomicBool::new(true),
        };
        let route: cidr::Ipv4Cidr = "10.20.0.0/24".parse().unwrap();
        let add = RoutePatch {
            action: ConfigPatchAction::Add as i32,
            cidr: Some("10.20.0.0/24".parse::<cidr::Ipv4Inet>().unwrap().into()),
        };
        let clear = RoutePatch {
            action: ConfigPatchAction::Clear as i32,
            ..Default::default()
        };
        let failed = crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                enable_manual_routes: Some(true),
                routes: vec![add],
                ..Default::default()
            },
            Some(&persistence),
        )
        .await;
        assert!(failed.is_err());
        assert_eq!(instance.toml_config().unwrap().get_routes(), None);
        assert_eq!(
            instance.runtime_config.snapshot().services.manual_routes,
            None
        );
        assert!(persistence.writes.lock().unwrap().is_empty());
        persistence.fail.store(false, Ordering::Relaxed);

        for (mode, patches, expected) in [
            (Some(true), Vec::new(), Some(Vec::new())),
            (Some(true), vec![add], Some(vec![route])),
            (Some(true), vec![clear], Some(Vec::new())),
            (Some(false), Vec::new(), None),
            // Released callers that omit the new mode keep their old behavior.
            (None, vec![add], Some(vec![route])),
            (None, vec![clear], None),
        ] {
            crate::management::apply_config_patch(
                &instance,
                InstanceConfigPatch {
                    enable_manual_routes: mode,
                    routes: patches,
                    ..Default::default()
                },
                Some(&persistence),
            )
            .await
            .unwrap();
            assert_eq!(instance.toml_config().unwrap().get_routes(), expected);
            assert_eq!(
                instance.runtime_config.snapshot().services.manual_routes,
                expected
                    .as_ref()
                    .map(|routes| routes.iter().copied().collect())
            );
            let writes = persistence.writes.lock().unwrap();
            let persisted = TomlConfig::new_from_str(writes.last().unwrap()).unwrap();
            assert_eq!(persisted.get_routes(), expected);
            assert_eq!(instance.peer_id(), peer_id);
            assert_eq!(instance.state(), CoreInstanceState::Running);
        }
        instance.stop().await;
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn manual_route_patch_with_an_invalid_prefix_changes_nothing() {
        use easytier_proto::{
            api::config::{ConfigPatchAction, InstanceConfigPatch, RoutePatch},
            common::Ipv4Inet,
        };

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let config = TomlConfig::new_from_str(
            "routes = ['10.20.0.0/24']\n\
             [network_identity]\nnetwork_name = 'manual-routes'\nnetwork_secret = 'secret'",
        )
        .unwrap();
        let instance =
            CoreInstance::from_toml(config, adapters(None, Arc::new(packet_sink))).unwrap();
        instance.start().await.unwrap();
        let persistence = RecordingConfigPatchPersistence {
            writes: std::sync::Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
        };
        let patch = |action, network_length| RoutePatch {
            action: action as i32,
            cidr: Some(Ipv4Inet {
                address: Some(std::net::Ipv4Addr::new(10, 30, 0, 0).into()),
                network_length,
            }),
        };
        let clear = RoutePatch {
            action: ConfigPatchAction::Clear as i32,
            ..Default::default()
        };
        let expected = Some(vec!["10.20.0.0/24".parse::<cidr::Ipv4Cidr>().unwrap()]);

        for mode in [Some(true), Some(false), None] {
            for routes in [
                vec![clear, patch(ConfigPatchAction::Add, 33)],
                vec![
                    clear,
                    patch(ConfigPatchAction::Add, 24),
                    patch(ConfigPatchAction::Add, 256),
                ],
                vec![patch(ConfigPatchAction::Remove, 33)],
            ] {
                let ret = crate::management::apply_config_patch(
                    &instance,
                    InstanceConfigPatch {
                        enable_manual_routes: mode,
                        routes,
                        ..Default::default()
                    },
                    Some(&persistence),
                )
                .await;
                assert!(ret.is_err(), "{mode:?}");
                assert_eq!(instance.toml_config().unwrap().get_routes(), expected);
                assert_eq!(
                    instance.runtime_config.snapshot().services.manual_routes,
                    expected
                        .as_ref()
                        .map(|routes| routes.iter().copied().collect())
                );
                assert!(persistence.writes.lock().unwrap().is_empty());
            }
        }
        instance.stop().await;
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn proxy_network_patch_with_an_invalid_prefix_changes_nothing() {
        use easytier_proto::{
            api::config::{ConfigPatchAction, InstanceConfigPatch, ProxyNetworkPatch},
            common::Ipv4Inet,
        };

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let config = TomlConfig::new_from_str(
            "[[proxy_network]]\ncidr = '10.20.0.0/24'\n\
             [network_identity]\nnetwork_name = 'proxy-networks'\nnetwork_secret = 'secret'",
        )
        .unwrap();
        let instance =
            CoreInstance::from_toml(config, adapters(None, Arc::new(packet_sink))).unwrap();
        instance.start().await.unwrap();
        let persistence = RecordingConfigPatchPersistence {
            writes: std::sync::Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
        };
        let inet = |network_length| Ipv4Inet {
            address: Some(std::net::Ipv4Addr::new(10, 30, 0, 0).into()),
            network_length,
        };
        let patch = |action, cidr: Option<u32>, mapped_cidr: Option<u32>| ProxyNetworkPatch {
            action: action as i32,
            cidr: cidr.map(inet),
            mapped_cidr: mapped_cidr.map(inet),
        };
        let clear = patch(ConfigPatchAction::Clear, None, None);
        let add = |cidr, mapped_cidr| patch(ConfigPatchAction::Add, cidr, mapped_cidr);
        let apply = |proxy_networks| {
            crate::management::apply_config_patch(
                &instance,
                InstanceConfigPatch {
                    proxy_networks,
                    ..Default::default()
                },
                Some(&persistence),
            )
        };
        let configured = || instance.toml_config().unwrap().get_proxy_cidrs();
        let running = || {
            let snapshot = instance.runtime_config.snapshot();
            snapshot.peer.runtime.core.routes.proxy_networks.clone()
        };
        let initial = configured();
        assert_eq!(running(), [proxy_network("10.20.0.0/24", None)]);

        for patches in [
            vec![clear, add(Some(33), None)],
            vec![clear, add(Some(24), Some(33))],
            vec![clear, add(Some(24), None), add(Some(256), None)],
            vec![clear, patch(ConfigPatchAction::Remove, Some(33), None)],
        ] {
            assert!(apply(patches.clone()).await.is_err(), "{patches:?}");
            assert_eq!(configured(), initial, "{patches:?}");
            assert_eq!(running(), [proxy_network("10.20.0.0/24", None)]);
            assert!(persistence.writes.lock().unwrap().is_empty());
        }

        // Prefixes that an action doesn't use are ignored, and valid patches apply in order.
        apply(vec![
            add(Some(16), None),
            patch(ConfigPatchAction::Clear, Some(33), None),
            add(None, Some(33)),
            add(Some(24), None),
        ])
        .await
        .unwrap();
        assert_eq!(running(), [proxy_network("10.30.0.0/24", None)]);
        assert_eq!(persistence.writes.lock().unwrap().len(), 1);
        instance.stop().await;
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn managed_credential_patch_is_durable_atomic_and_does_not_restart() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
        use easytier_proto::api::{
            config::InstanceConfigPatch,
            manage::{ManagedCredentialConfig, ManagedCredentialSet},
        };

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let config = TomlConfig::new_from_str(
            r#"
[network_identity]
network_name = "managed-network"
network_secret = "network-secret"

[source]
source = "web"
"#,
        )
        .unwrap();
        let instance =
            CoreInstance::from_toml(config, adapters(None, Arc::new(packet_sink))).unwrap();
        instance.start().await.unwrap();
        let peer_id = instance.peer_id();
        let secret = BASE64_STANDARD.encode([7u8; 32]);
        let patch = InstanceConfigPatch {
            managed_credentials: Some(ManagedCredentialSet {
                entries: vec![ManagedCredentialConfig {
                    credential_id: "managed".to_owned(),
                    credential_secret: secret.clone(),
                    groups: vec!["ops".to_owned()],
                    allow_relay: false,
                    allowed_proxy_cidrs: Vec::new(),
                    expiry_unix: 2_000_000_000,
                    reusable: Some(true),
                }],
            }),
            ..Default::default()
        };
        let persistence = RecordingConfigPatchPersistence {
            writes: std::sync::Mutex::new(Vec::new()),
            fail: AtomicBool::new(true),
        };

        let error =
            crate::management::apply_config_patch(&instance, patch.clone(), Some(&persistence))
                .await
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("injected config persistence failure")
        );
        assert!(
            instance
                .toml_config()
                .unwrap()
                .get_managed_credentials()
                .is_empty()
        );
        let private_bytes: [u8; 32] = BASE64_STANDARD.decode(&secret).unwrap().try_into().unwrap();
        let public_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_bytes));
        assert!(
            !instance
                .credential_manager()
                .is_pubkey_trusted(public_key.as_bytes())
        );

        persistence.fail.store(false, Ordering::Relaxed);
        crate::management::apply_config_patch(&instance, patch, Some(&persistence))
            .await
            .unwrap();

        assert_eq!(instance.peer_id(), peer_id);
        assert_eq!(instance.state(), CoreInstanceState::Running);
        assert!(
            instance
                .credential_manager()
                .is_pubkey_trusted(public_key.as_bytes())
        );
        assert_eq!(
            instance
                .toml_config()
                .unwrap()
                .get_managed_credentials()
                .len(),
            1
        );
        let persisted = persistence.writes.lock().unwrap();
        assert_eq!(persisted.len(), 1);
        assert!(persisted[0].contains(&secret));
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn ordinary_config_patch_is_durable_before_commit() {
        use easytier_proto::api::config::InstanceConfigPatch;

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let config = TomlConfig::new_from_str(
            r#"
instance_name = "durable-ordinary-patch"
hostname = "before"

[network_identity]
network_name = "durable-network"
network_secret = "network-secret"

[source]
source = "web"
"#,
        )
        .unwrap();
        let instance =
            CoreInstance::from_toml(config, adapters(None, Arc::new(packet_sink))).unwrap();
        instance.start().await.unwrap();
        let patch = InstanceConfigPatch {
            hostname: Some("after".to_owned()),
            dns: Some(easytier_proto::core_config::DnsConfigRaw {
                domain: Some("saved.test".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let persistence = RecordingConfigPatchPersistence {
            writes: std::sync::Mutex::new(Vec::new()),
            fail: AtomicBool::new(true),
        };

        let error =
            crate::management::apply_config_patch(&instance, patch.clone(), Some(&persistence))
                .await
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("injected config persistence failure")
        );
        assert_eq!(instance.toml_config().unwrap().get_hostname(), "before");
        assert_eq!(instance.toml_config().unwrap().get_dns(), None);

        persistence.fail.store(false, Ordering::Relaxed);
        crate::management::apply_config_patch(&instance, patch, Some(&persistence))
            .await
            .unwrap();

        assert_eq!(instance.toml_config().unwrap().get_hostname(), "after");
        assert_eq!(
            instance.toml_config().unwrap().get_dns().unwrap().domain,
            Some("saved.test".to_owned())
        );
        {
            let persisted = persistence.writes.lock().unwrap();
            assert_eq!(persisted.len(), 1);
            assert!(persisted[0].contains("hostname = \"after\""));
            assert!(persisted[0].contains("domain = \"saved.test\""));
        }
        instance.stop().await;
    }

    #[cfg(all(feature = "management", feature = "vpn-portal"))]
    #[tokio::test]
    async fn portal_client_patch_restores_durable_state_after_failures() {
        use easytier_proto::api::{
            config::{ConfigPatchAction, InstanceConfigPatch, VpnPortalClientPatch},
            manage::VpnPortalClientConfig,
        };

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut host_adapters = adapters(None, Arc::new(packet_sink));
        host_adapters.vpn_portal = Some(Arc::new(RejectingPortalHost));
        let instance = CoreInstance::from_toml(
            TomlConfig::new_from_str(
                r#"
instance_name = "durable-portal-patch"
ipv4 = "10.82.0.1/24"

[network_identity]
network_name = "durable-portal-network"
network_secret = "network-secret"

[vpn_portal_config]
wireguard_listen = "0.0.0.0:51820"

[[vpn_portal_config.clients]]
name = "alice"
virtual_ip = "10.82.0.2/24"

[source]
source = "web"
"#,
            )
            .unwrap(),
            host_adapters,
        )
        .unwrap();
        instance.set_state(CoreInstanceState::Running);
        let persistence = RecordingConfigPatchPersistence {
            writes: std::sync::Mutex::new(Vec::new()),
            fail: AtomicBool::new(true),
        };

        let error = crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                vpn_portal_clients: vec![
                    VpnPortalClientPatch {
                        action: ConfigPatchAction::Remove as i32,
                        client: Some(VpnPortalClientConfig {
                            name: "alice".to_owned(),
                            ..Default::default()
                        }),
                    },
                    VpnPortalClientPatch {
                        action: ConfigPatchAction::Add as i32,
                        client: Some(VpnPortalClientConfig {
                            name: "bob".to_owned(),
                            virtual_ip: "10.82.0.3/24".to_owned(),
                            ..Default::default()
                        }),
                    },
                ],
                ..Default::default()
            },
            Some(&persistence),
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("injected config persistence failure")
        );
        let clients = instance
            .toml_config()
            .unwrap()
            .get_vpn_portal_config()
            .unwrap()
            .clients;
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].name, "alice");
        assert!(persistence.writes.lock().unwrap().is_empty());

        persistence.fail.store(false, Ordering::Relaxed);
        let error = crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                vpn_portal_clients: vec![
                    VpnPortalClientPatch {
                        action: ConfigPatchAction::Remove as i32,
                        client: Some(VpnPortalClientConfig {
                            name: "alice".to_owned(),
                            ..Default::default()
                        }),
                    },
                    VpnPortalClientPatch {
                        action: ConfigPatchAction::Add as i32,
                        client: Some(VpnPortalClientConfig {
                            name: "bob".to_owned(),
                            virtual_ip: "10.82.0.3/24".to_owned(),
                            ..Default::default()
                        }),
                    },
                ],
                ..Default::default()
            },
            Some(&persistence),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("injected portal update failure"));

        crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                hostname: Some("after-rollback".to_owned()),
                ..Default::default()
            },
            Some(&persistence),
        )
        .await
        .unwrap();

        {
            let persisted = persistence.writes.lock().unwrap();
            assert_eq!(persisted.len(), 3);
            assert!(persisted[0].contains("name = \"bob\""));
            assert!(persisted[1].contains("name = \"alice\""));
            assert!(persisted[2].contains("name = \"alice\""));
            assert!(!persisted[2].contains("name = \"bob\""));
        }
        instance.peer_manager.clear_resources().await;
    }

    #[cfg(all(feature = "management", not(feature = "proxy-smoltcp-stack")))]
    #[tokio::test]
    async fn unavailable_gateway_patch_does_not_commit_shared_toml() {
        use easytier_proto::{
            api::config::{ConfigPatchAction, InstanceConfigPatch, PortForwardPatch},
            common::{PortForwardConfigPb, SocketType},
        };

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let instance = CoreInstance::from_toml(
            crate::config::toml::TomlConfig::new_from_str(
                "instance_name = \"rejected-gateway-patch\"",
            )
            .unwrap(),
            adapters(None, Arc::new(packet_sink)),
        )
        .unwrap();
        instance.start().await.unwrap();

        let error = crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                port_forwards: vec![PortForwardPatch {
                    action: ConfigPatchAction::Add as i32,
                    cfg: Some(PortForwardConfigPb {
                        bind_addr: Some(
                            "127.0.0.1:18080"
                                .parse::<std::net::SocketAddr>()
                                .unwrap()
                                .into(),
                        ),
                        dst_addr: Some(
                            "10.144.144.2:8080"
                                .parse::<std::net::SocketAddr>()
                                .unwrap()
                                .into(),
                        ),
                        socket_type: SocketType::Tcp as i32,
                        ..Default::default()
                    }),
                }],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("does not include the smoltcp gateway"),
            "unexpected patch error: {error:#}"
        );
        assert!(
            instance
                .toml_config()
                .unwrap()
                .get_port_forwards()
                .is_empty()
        );
        assert!(
            instance
                .runtime_config
                .snapshot()
                .services
                .gateway
                .port_forwards
                .is_empty()
        );
        instance.stop().await;
    }
    #[cfg(all(feature = "management", feature = "vpn-portal"))]
    #[tokio::test]
    async fn rejected_portal_address_patch_does_not_commit_shared_toml() {
        use easytier_proto::api::config::InstanceConfigPatch;

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let instance = CoreInstance::from_toml(
            crate::config::toml::TomlConfig::new_from_str(
                r#"
instance_name = "rejected-portal-address-patch"
ipv4 = "10.82.0.1/24"

[network_identity]
network_name = "rejected-portal-address-patch"
network_secret = "portal-network-secret"

[vpn_portal_config]
wireguard_listen = "0.0.0.0:51820"

[[vpn_portal_config.clients]]
name = "alice"
virtual_ip = "10.82.0.2/24"
"#,
            )
            .unwrap(),
            adapters(None, Arc::new(packet_sink)),
        )
        .unwrap();
        instance.set_state(CoreInstanceState::Running);

        let error = crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                ipv4: Some("10.82.0.2/24".parse::<cidr::Ipv4Inet>().unwrap().into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();

        assert!(
            error.to_string().contains("unusable virtual IP"),
            "unexpected config patch error: {error:#}"
        );
        assert_eq!(
            instance.toml_config().unwrap().get_ipv4().unwrap(),
            "10.82.0.1/24".parse().unwrap()
        );
        assert_eq!(
            instance
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .core
                .routes
                .ipv4
                .as_ref()
                .unwrap()
                .address,
            "10.82.0.1".parse::<IpAddr>().unwrap()
        );
        instance.peer_manager.clear_resources().await;
    }

    #[cfg(feature = "web-client")]
    #[tokio::test]
    async fn ignored_gateway_patch_remains_in_toml_config() {
        use easytier_proto::{
            api::config::{ConfigPatchAction, InstanceConfigPatch, PortForwardPatch, UrlPatch},
            common::{PortForwardConfigPb, SocketType},
        };

        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let toml_config = crate::config::toml::TomlConfig::new_from_str(
            "instance_name = \"ignored-gateway-patch\"",
        )
        .unwrap();
        let mut host_adapters = adapters(None, Arc::new(packet_sink));
        host_adapters.config.ignore_unsupported_config = true;
        host_adapters.config.gateway_enabled = false;
        host_adapters.config.endpoint_protocols = vec!["tcp".to_owned(), "udp".to_owned()];
        let instance = CoreInstance::from_toml(toml_config, host_adapters).unwrap();
        instance.start().await.unwrap();

        crate::management::apply_config_patch(
            &instance,
            InstanceConfigPatch {
                port_forwards: vec![PortForwardPatch {
                    action: ConfigPatchAction::Add as i32,
                    cfg: Some(PortForwardConfigPb {
                        bind_addr: Some(
                            "127.0.0.1:18080"
                                .parse::<std::net::SocketAddr>()
                                .unwrap()
                                .into(),
                        ),
                        dst_addr: Some(
                            "10.144.144.2:8080"
                                .parse::<std::net::SocketAddr>()
                                .unwrap()
                                .into(),
                        ),
                        socket_type: SocketType::Tcp as i32,
                        ..Default::default()
                    }),
                }],
                connectors: vec![UrlPatch {
                    action: ConfigPatchAction::Add as i32,
                    url: Some("quic://127.0.0.1:11010".parse::<url::Url>().unwrap().into()),
                }],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(instance.toml_config().unwrap().get_port_forwards().len(), 1);
        assert!(
            instance
                .runtime_config
                .snapshot()
                .services
                .gateway
                .port_forwards
                .is_empty()
        );
        assert!(instance.list_connectors().is_empty());
        instance.stop().await;
    }

    #[tokio::test]
    async fn dropping_core_instance_requests_host_shutdown() {
        struct DropAwareRuntimeHost(Arc<AtomicBool>);

        #[async_trait]
        impl InstanceRuntimeHost for DropAwareRuntimeHost {
            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                Ok(None)
            }

            async fn shutdown(&self) {}

            fn request_shutdown(&self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters(None, Arc::new(packet_sink));
        adapters.instance_runtime = Arc::new(DropAwareRuntimeHost(shutdown_requested.clone()));
        let instance = CoreInstance::new(test_config("drop-cleanup"), adapters).unwrap();

        drop(instance);

        assert!(shutdown_requested.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn host_prepare_failure_runs_unified_cleanup() {
        #[derive(Default)]
        struct FailingRuntimeHost {
            shutdown_calls: AtomicUsize,
        }

        #[async_trait]
        impl InstanceRuntimeHost for FailingRuntimeHost {
            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                anyhow::bail!("host prepare failed")
            }

            async fn shutdown(&self) {
                self.shutdown_calls.fetch_add(1, Ordering::Relaxed);
            }
        }

        let runtime_host = Arc::new(FailingRuntimeHost::default());
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters(None, Arc::new(packet_sink));
        adapters.instance_runtime = runtime_host.clone();
        let instance = CoreInstance::new(test_config("host-prepare-failure"), adapters).unwrap();

        let error = instance.start().await.unwrap_err();

        assert!(error.to_string().contains("host prepare failed"));
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
        assert!(!instance.is_ready());
        assert_eq!(runtime_host.shutdown_calls.load(Ordering::Relaxed), 1);
        assert!(
            instance
                .latest_error()
                .unwrap()
                .contains("host prepare failed")
        );
    }

    #[tokio::test]
    async fn manager_reports_only_stopped_instances_with_errors() {
        use crate::instance::manager::{InstanceFactory, InstanceManager};

        struct StateTestFactory;

        impl InstanceFactory for StateTestFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                CoreInstance::from_toml(config, adapters(None, Arc::new(packet_sink)))
            }
        }

        fn create_instance(
            manager: &InstanceManager<StateTestFactory>,
            name: &str,
        ) -> Arc<CoreInstance<TestHost>> {
            let config = TomlConfig::new_from_str(&format!("instance_name = \"{name}\"")).unwrap();
            manager.create(config, ()).unwrap()
        }

        let manager = InstanceManager::new(StateTestFactory, None);
        let running = create_instance(&manager, "running");
        running
            .latest_error
            .write()
            .replace("old startup error".to_owned());
        running.set_state(CoreInstanceState::Running);

        let starting = create_instance(&manager, "starting");
        starting
            .latest_error
            .write()
            .replace("old startup error".to_owned());
        starting.set_state(CoreInstanceState::Starting);

        let stopped_without_error = create_instance(&manager, "stopped-without-error");
        stopped_without_error.set_state(CoreInstanceState::Stopped);

        let stopped_with_blank_error = create_instance(&manager, "stopped-with-blank-error");
        stopped_with_blank_error
            .latest_error
            .write()
            .replace("  \n".to_owned());
        stopped_with_blank_error.set_state(CoreInstanceState::Stopped);

        let failed = create_instance(&manager, "failed");
        failed
            .latest_error
            .write()
            .replace("startup failed".to_owned());
        failed.set_state(CoreInstanceState::Stopped);
        let failed_id = failed.instance_id();

        assert_eq!(manager.failed_instance_ids(), vec![failed_id]);

        manager.delete_network_instances([failed_id]).await.unwrap();
        assert!(manager.failed_instance_ids().is_empty());
    }

    #[tokio::test]
    async fn aborting_host_prepare_runs_unified_cleanup() {
        #[derive(Default)]
        struct BlockingPrepareRuntimeHost {
            prepare_started: Notify,
            prepare_release: Notify,
            shutdown_calls: AtomicUsize,
        }

        #[async_trait]
        impl InstanceRuntimeHost for BlockingPrepareRuntimeHost {
            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                self.prepare_started.notify_one();
                self.prepare_release.notified().await;
                Ok(None)
            }

            async fn shutdown(&self) {
                self.shutdown_calls.fetch_add(1, Ordering::Relaxed);
            }
        }

        let runtime_host = Arc::new(BlockingPrepareRuntimeHost::default());
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters(None, Arc::new(packet_sink));
        adapters.instance_runtime = runtime_host.clone();
        let instance = CoreInstance::new(test_config("aborted-host-prepare"), adapters).unwrap();
        let start = tokio::spawn({
            let instance = instance.clone();
            async move { instance.start().await }
        });
        runtime_host.prepare_started.notified().await;

        start.abort();
        assert!(start.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), async {
            while instance.state() != CoreInstanceState::Stopped {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborted Host prepare should stop the instance");

        assert!(!instance.is_ready());
        assert_eq!(runtime_host.shutdown_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn host_executor_routes_lifecycle_and_cancelled_start() {
        struct ExecutorRuntimeHost {
            handle: tokio::runtime::Handle,
            block_prepare: bool,
            prepare_started: Notify,
            shutdown_calls: AtomicUsize,
        }

        #[async_trait]
        impl InstanceRuntimeHost for ExecutorRuntimeHost {
            fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
                Some(self.handle.clone())
            }

            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                assert_eq!(tokio::runtime::Handle::current().id(), self.handle.id());
                self.prepare_started.notify_one();
                if self.block_prepare {
                    std::future::pending::<()>().await;
                }
                Ok(None)
            }

            async fn shutdown(&self) {
                assert_eq!(tokio::runtime::Handle::current().id(), self.handle.id());
                self.shutdown_calls.fetch_add(1, Ordering::Relaxed);
            }
        }

        for block_prepare in [false, true] {
            let executor = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let caller = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let runtime_host = Arc::new(ExecutorRuntimeHost {
                handle: executor.handle().clone(),
                block_prepare,
                prepare_started: Notify::new(),
                shutdown_calls: AtomicUsize::new(0),
            });
            let instance = {
                let _runtime = executor.enter();
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                let mut adapters = adapters(None, Arc::new(packet_sink));
                adapters.instance_runtime = runtime_host.clone();
                CoreInstance::new(test_config("host-executor"), adapters).unwrap()
            };
            caller.block_on(async {
                if block_prepare {
                    let start = tokio::spawn({
                        let instance = instance.clone();
                        async move { instance.start().await }
                    });
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        runtime_host.prepare_started.notified(),
                    )
                    .await
                    .unwrap();
                    start.abort();
                    assert!(start.await.unwrap_err().is_cancelled());
                } else {
                    instance.start().await.unwrap();
                    assert_eq!(instance.state(), CoreInstanceState::Running);
                    instance.stop().await;
                }
                tokio::time::timeout(Duration::from_secs(2), async {
                    while instance.state() != CoreInstanceState::Stopped {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("lifecycle cleanup must complete on the Host executor");
                assert_eq!(runtime_host.shutdown_calls.load(Ordering::Relaxed), 1);
            });
        }
    }

    #[test]
    fn cancelled_stop_before_executor_poll_still_finishes_cleanup() {
        struct ExecutorRuntimeHost {
            handle: tokio::runtime::Handle,
            shutdown_calls: AtomicUsize,
        }

        #[async_trait]
        impl InstanceRuntimeHost for ExecutorRuntimeHost {
            fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
                Some(self.handle.clone())
            }

            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                Ok(None)
            }

            async fn shutdown(&self) {
                assert_eq!(tokio::runtime::Handle::current().id(), self.handle.id());
                self.shutdown_calls.fetch_add(1, Ordering::Relaxed);
            }
        }

        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let runtime_host = Arc::new(ExecutorRuntimeHost {
            handle: executor.handle().clone(),
            shutdown_calls: AtomicUsize::new(0),
        });
        let instance = {
            let _runtime = executor.enter();
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            let mut adapters = adapters(None, Arc::new(packet_sink));
            adapters.instance_runtime = runtime_host.clone();
            CoreInstance::new(test_config("cancel-stop-before-poll"), adapters).unwrap()
        };
        executor.block_on(instance.start()).unwrap();
        assert_eq!(instance.state(), CoreInstanceState::Running);

        let caller = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        caller.block_on(async {
            // The instance executor is not driven here, so the dispatched stop
            // cannot be polled before its caller is cancelled.
            let mut stop = Box::pin(instance.stop());
            assert!(futures::poll!(&mut stop).is_pending());
            drop(stop);
        });
        drop(caller);

        executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), async {
                while instance.state() != CoreInstanceState::Stopped {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("cancelled stop must still finish on the instance executor");
        });
        assert_eq!(runtime_host.shutdown_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn cancelled_delete_finishes_stop_and_keeps_wait_blocked() {
        use std::{path::Path, path::PathBuf};

        use crate::{
            config::toml::TomlConfig,
            instance::manager::InstanceFactory,
            management::{
                ConfigFileControl, ConfigFilePermission, ConfigFileStorage, InstanceManager,
                InstanceMutationHooks, ProcessManagementRpc,
            },
        };
        use easytier_proto::{
            api::manage::{DeleteNetworkInstanceRequest, WebClientService},
            rpc_types::controller::BaseController,
        };

        #[derive(Default)]
        struct BlockingRuntimeHost {
            shutdown_started: Notify,
            shutdown_release: Notify,
        }

        #[async_trait]
        impl InstanceRuntimeHost for BlockingRuntimeHost {
            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                Ok(None)
            }

            async fn shutdown(&self) {
                self.shutdown_started.notify_one();
                self.shutdown_release.notified().await;
            }
        }

        struct BlockingFactory {
            runtime_host: Arc<BlockingRuntimeHost>,
            process_runtime: Arc<CoreProcessRuntime>,
        }

        impl InstanceFactory for BlockingFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                let mut adapters = adapters_with_process_runtime(
                    None,
                    Arc::new(packet_sink),
                    self.process_runtime.clone(),
                );
                adapters.instance_runtime = self.runtime_host.clone();
                CoreInstance::from_toml(config, adapters)
            }
        }

        impl crate::management::ProcessRuntimeProvider for BlockingFactory {
            fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
                self.process_runtime.clone()
            }
        }

        #[derive(Default)]
        struct RecordingStorage(AtomicBool);

        #[async_trait]
        impl ConfigFileStorage for RecordingStorage {
            async fn inspect(&self, path: &Path) -> ConfigFileControl {
                ConfigFileControl::new(Some(path.to_owned()), ConfigFilePermission::default())
            }

            async fn read(&self, _path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }

            async fn write(&self, _path: &Path, _contents: &[u8]) -> anyhow::Result<()> {
                Ok(())
            }

            async fn remove(&self, _path: &Path) -> anyhow::Result<()> {
                self.0.store(true, Ordering::Release);
                Ok(())
            }
        }

        #[derive(Default)]
        struct RecordingHooks(AtomicBool);

        #[async_trait]
        impl InstanceMutationHooks for RecordingHooks {
            async fn post_remove_network_instances(
                &self,
                _instance_ids: &[uuid::Uuid],
            ) -> Result<(), String> {
                self.0.store(true, Ordering::Release);
                Ok(())
            }
        }

        let runtime_host = Arc::new(BlockingRuntimeHost::default());
        let process_runtime = CoreProcessRuntime::new();
        let instances = Arc::new(InstanceManager::new(
            BlockingFactory {
                runtime_host: runtime_host.clone(),
                process_runtime,
            },
            Some(tokio::runtime::Handle::current()),
        ));
        let config = TomlConfig::default();
        config.set_listeners(Vec::new());
        let instance_id = config.get_id();
        instances
            .run_network_instance(
                config,
                ConfigFileControl::new(
                    Some(PathBuf::from("cancelled-delete.toml")),
                    ConfigFilePermission::default(),
                ),
            )
            .unwrap();
        let storage = Arc::new(RecordingStorage::default());
        let hooks = Arc::new(RecordingHooks::default());
        let rpc = ProcessManagementRpc::<BlockingFactory>::new(
            instances.clone(),
            hooks.clone(),
            storage.clone(),
        );

        let deletion = tokio::spawn(async move {
            rpc.delete_network_instance(
                BaseController::default(),
                DeleteNetworkInstanceRequest {
                    inst_ids: vec![instance_id.into()],
                    disable_only: false,
                },
            )
            .await
        });
        runtime_host.shutdown_started.notified().await;
        deletion.abort();
        assert!(deletion.await.unwrap_err().is_cancelled());
        assert!(instances.mutation_lock().try_lock().is_err());
        assert!(
            instances
                .retain_network_instances(&[])
                .await
                .unwrap()
                .is_empty()
        );

        let mut wait = tokio::spawn({
            let instances = instances.clone();
            async move { instances.wait().await }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut wait)
                .await
                .is_err()
        );

        runtime_host.shutdown_release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !storage.0.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(1), wait)
            .await
            .unwrap()
            .unwrap();
        assert!(hooks.0.load(Ordering::Acquire));
        assert!(instances.instances().is_empty());
    }

    #[cfg(feature = "web-client")]
    #[tokio::test]
    async fn process_management_rpc_owns_instance_create_list_and_delete() {
        use crate::{
            config::toml::TomlConfig,
            instance::manager::InstanceFactory,
            management::{
                InstanceManager, ProcessManagementRpc, UnsupportedConfigFileStorage,
                register_web_client_rpc,
            },
            rpc::service_registry::ServiceRegistry,
        };
        use easytier_proto::{
            api::manage::{
                DeleteNetworkInstanceRequest, ListNetworkInstanceRequest, NetworkConfig,
                NetworkingMethod, RunNetworkInstanceRequest, WebClientService,
            },
            common::RpcDescriptor,
            rpc_types::controller::BaseController,
        };

        struct ManagementTestFactory(Arc<CoreProcessRuntime>);

        impl InstanceFactory for ManagementTestFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                CoreInstance::from_toml(
                    config,
                    adapters_with_process_runtime(None, Arc::new(packet_sink), self.0.clone()),
                )
            }
        }

        impl crate::management::ProcessRuntimeProvider for ManagementTestFactory {
            fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
                self.0.clone()
            }
        }

        let instances = Arc::new(InstanceManager::new(
            ManagementTestFactory(CoreProcessRuntime::new()),
            Some(tokio::runtime::Handle::current()),
        ));
        let registry = ServiceRegistry::new();
        register_web_client_rpc(
            instances.clone(),
            &registry,
            Arc::new(()),
            Arc::new(UnsupportedConfigFileStorage),
        );
        assert_eq!(
            registry.get_method_name(&RpcDescriptor {
                domain_name: String::new(),
                service_name: "ConfigRpc".to_owned(),
                proto_name: "ConfigRpc".to_owned(),
                method_index: 2,
            }),
            Some("get_config".to_owned())
        );
        assert_eq!(
            registry.get_method_name(&RpcDescriptor {
                domain_name: String::new(),
                service_name: "WebClientService".to_owned(),
                proto_name: "WebClientService".to_owned(),
                method_index: 1,
            }),
            Some("validate_config".to_owned())
        );
        let rpc = ProcessManagementRpc::<ManagementTestFactory>::new(
            instances.clone(),
            Arc::new(()),
            Arc::new(UnsupportedConfigFileStorage),
        );
        let created = rpc
            .run_network_instance(
                BaseController::default(),
                RunNetworkInstanceRequest {
                    config: Some(NetworkConfig {
                        network_name: Some("managed-process-rpc".to_owned()),
                        networking_method: Some(NetworkingMethod::Standalone.into()),
                        ..Default::default()
                    }),
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .inst_id
            .unwrap();

        let listed = rpc
            .list_network_instance(BaseController::default(), ListNetworkInstanceRequest {})
            .await
            .unwrap();
        assert_eq!(listed.inst_ids, vec![created]);

        let deleted = rpc
            .delete_network_instance(
                BaseController::default(),
                DeleteNetworkInstanceRequest {
                    inst_ids: vec![created],
                    disable_only: false,
                },
            )
            .await
            .unwrap();
        assert!(deleted.remain_inst_ids.is_empty());
        assert!(instances.instances().is_empty());
    }

    #[cfg(feature = "web-client")]
    #[tokio::test]
    async fn process_management_rpc_reports_disable_separately_from_removal() {
        use crate::{
            config::toml::TomlConfig,
            instance::manager::InstanceFactory,
            management::{
                InstanceManager, InstanceMutationHooks, ProcessManagementRpc,
                UnsupportedConfigFileStorage,
            },
        };
        use easytier_proto::{
            api::manage::{
                DeleteNetworkInstanceRequest, NetworkConfig, NetworkingMethod,
                RunNetworkInstanceRequest, WebClientService,
            },
            rpc_types::controller::BaseController,
        };

        struct ManagementTestFactory(Arc<CoreProcessRuntime>);

        impl InstanceFactory for ManagementTestFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                CoreInstance::from_toml(
                    config,
                    adapters_with_process_runtime(None, Arc::new(packet_sink), self.0.clone()),
                )
            }
        }

        impl crate::management::ProcessRuntimeProvider for ManagementTestFactory {
            fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
                self.0.clone()
            }
        }

        #[derive(Default)]
        struct ProfileHooks {
            removed: std::sync::Mutex<Vec<uuid::Uuid>>,
            disabled: std::sync::Mutex<Vec<uuid::Uuid>>,
        }

        #[async_trait]
        impl InstanceMutationHooks for ProfileHooks {
            async fn post_remove_network_instances(
                &self,
                instance_ids: &[uuid::Uuid],
            ) -> Result<(), String> {
                self.removed.lock().unwrap().extend(instance_ids);
                Ok(())
            }

            async fn post_disable_network_instances(
                &self,
                instance_ids: &[uuid::Uuid],
            ) -> Result<(), String> {
                self.disabled.lock().unwrap().extend(instance_ids);
                Ok(())
            }
        }

        // A Host without stored profiles only implements the removal hook.
        #[derive(Default)]
        struct RemovalOnlyHooks(std::sync::Mutex<Vec<uuid::Uuid>>);

        #[async_trait]
        impl InstanceMutationHooks for RemovalOnlyHooks {
            async fn post_remove_network_instances(
                &self,
                instance_ids: &[uuid::Uuid],
            ) -> Result<(), String> {
                self.0.lock().unwrap().extend(instance_ids);
                Ok(())
            }
        }

        async fn run<H: InstanceMutationHooks>(
            instances: &Arc<InstanceManager<ManagementTestFactory>>,
            hooks: Arc<H>,
            disable_only: bool,
        ) -> uuid::Uuid {
            let rpc = ProcessManagementRpc::<ManagementTestFactory>::new(
                instances.clone(),
                hooks,
                Arc::new(UnsupportedConfigFileStorage),
            );
            let created = rpc
                .run_network_instance(
                    BaseController::default(),
                    RunNetworkInstanceRequest {
                        config: Some(NetworkConfig {
                            network_name: Some("managed-process-rpc".to_owned()),
                            networking_method: Some(NetworkingMethod::Standalone.into()),
                            ..Default::default()
                        }),
                        overwrite: true,
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .inst_id
                .unwrap();
            let deleted = rpc
                .delete_network_instance(
                    BaseController::default(),
                    DeleteNetworkInstanceRequest {
                        inst_ids: vec![created],
                        disable_only,
                    },
                )
                .await
                .unwrap();
            // Either way the Instance itself is stopped and gone.
            assert!(deleted.remain_inst_ids.is_empty());
            assert!(instances.instances().is_empty());
            created.into()
        }

        let instances = Arc::new(InstanceManager::new(
            ManagementTestFactory(CoreProcessRuntime::new()),
            Some(tokio::runtime::Handle::current()),
        ));

        let hooks = Arc::new(ProfileHooks::default());
        let disabled = run(&instances, hooks.clone(), true).await;
        assert_eq!(hooks.disabled.lock().unwrap().as_slice(), &[disabled]);
        assert!(hooks.removed.lock().unwrap().is_empty());

        let removed = run(&instances, hooks.clone(), false).await;
        assert_eq!(hooks.removed.lock().unwrap().as_slice(), &[removed]);
        assert_eq!(hooks.disabled.lock().unwrap().as_slice(), &[disabled]);

        let removal_only = Arc::new(RemovalOnlyHooks::default());
        let disabled = run(&instances, removal_only.clone(), true).await;
        assert_eq!(removal_only.0.lock().unwrap().as_slice(), &[disabled]);

        // Managers released before this field existed omit it.
        let legacy: DeleteNetworkInstanceRequest =
            serde_json::from_value(serde_json::json!({ "inst_ids": [] })).unwrap();
        assert!(!legacy.disable_only);
    }

    #[cfg(feature = "web-client")]
    #[tokio::test]
    async fn process_management_rpc_collects_only_requested_instances() {
        use std::{collections::VecDeque, sync::Mutex as StdMutex};

        use crate::{
            config::toml::TomlConfig,
            instance::manager::InstanceFactory,
            management::{InstanceManager, ProcessManagementRpc, UnsupportedConfigFileStorage},
        };
        use easytier_proto::{
            api::manage::{CollectNetworkInfoRequest, WebClientService},
            rpc_types::controller::BaseController,
        };

        #[derive(Default)]
        struct RecordingRuntimeHost {
            collection_count: AtomicUsize,
        }

        #[async_trait]
        impl InstanceRuntimeHost for RecordingRuntimeHost {
            async fn prepare(
                &self,
                _packet_plane: Arc<CorePacketPlane>,
            ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                Ok(None)
            }

            async fn shutdown(&self) {}

            fn management_events(&self) -> Vec<String> {
                self.collection_count.fetch_add(1, Ordering::Relaxed);
                Vec::new()
            }
        }

        struct RecordingFactory {
            process_runtime: Arc<CoreProcessRuntime>,
            runtime_hosts: StdMutex<VecDeque<Arc<RecordingRuntimeHost>>>,
        }

        impl InstanceFactory for RecordingFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let runtime_host = self.runtime_hosts.lock().unwrap().pop_front().unwrap();
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                let mut adapters = adapters_with_process_runtime(
                    None,
                    Arc::new(packet_sink),
                    self.process_runtime.clone(),
                );
                adapters.instance_runtime = runtime_host;
                CoreInstance::from_toml(config, adapters)
            }
        }

        let requested_runtime = Arc::new(RecordingRuntimeHost::default());
        let unrequested_runtime = Arc::new(RecordingRuntimeHost::default());
        let instances = Arc::new(InstanceManager::new(
            RecordingFactory {
                process_runtime: CoreProcessRuntime::new(),
                runtime_hosts: StdMutex::new(VecDeque::from([
                    requested_runtime.clone(),
                    unrequested_runtime.clone(),
                ])),
            },
            Some(tokio::runtime::Handle::current()),
        ));
        let requested_id = uuid::Uuid::new_v4();
        let unrequested_id = uuid::Uuid::new_v4();
        for instance_id in [requested_id, unrequested_id] {
            let config = TomlConfig::default();
            config.set_id(instance_id);
            config.set_listeners(Vec::new());
            instances
                .create(config, ())
                .unwrap()
                .set_state(CoreInstanceState::Running);
        }
        let rpc = ProcessManagementRpc::<RecordingFactory>::new(
            instances,
            Arc::new(()),
            Arc::new(UnsupportedConfigFileStorage),
        );

        let response = rpc
            .collect_network_info(
                BaseController::default(),
                CollectNetworkInfoRequest {
                    inst_ids: vec![
                        requested_id.into(),
                        requested_id.into(),
                        uuid::Uuid::new_v4().into(),
                    ],
                },
            )
            .await
            .unwrap();
        let info = response.info.unwrap().map;
        assert_eq!(info.len(), 1);
        assert!(info.contains_key(&requested_id.to_string()));
        assert_eq!(
            requested_runtime.collection_count.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            unrequested_runtime.collection_count.load(Ordering::Relaxed),
            0
        );

        let response = rpc
            .collect_network_info(
                BaseController::default(),
                CollectNetworkInfoRequest::default(),
            )
            .await
            .unwrap();
        assert_eq!(response.info.unwrap().map.len(), 2);
        assert_eq!(
            requested_runtime.collection_count.load(Ordering::Relaxed),
            2
        );
        assert_eq!(
            unrequested_runtime.collection_count.load(Ordering::Relaxed),
            1
        );
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn owned_selection_and_cleanup_share_the_canonical_transaction() {
        use crate::{
            config::toml::TomlConfig,
            instance::manager::InstanceFactory,
            management::{
                ConfigFileControl, InstanceManager, InstanceMutationHooks, ProcessManagement,
                UnsupportedConfigFileStorage,
            },
        };

        struct ManagementTestFactory(Arc<CoreProcessRuntime>);

        impl InstanceFactory for ManagementTestFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                CoreInstance::from_toml(
                    config,
                    adapters_with_process_runtime(None, Arc::new(packet_sink), self.0.clone()),
                )
            }
        }

        impl crate::management::ProcessRuntimeProvider for ManagementTestFactory {
            fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
                self.0.clone()
            }
        }

        #[derive(Default)]
        struct BlockingRemovalHook {
            entered: Notify,
            release: Notify,
            removed: std::sync::Mutex<Vec<Vec<uuid::Uuid>>>,
        }

        #[async_trait]
        impl InstanceMutationHooks for BlockingRemovalHook {
            async fn post_remove_network_instances(
                &self,
                instance_ids: &[uuid::Uuid],
            ) -> Result<(), String> {
                self.removed.lock().unwrap().push(instance_ids.to_vec());
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            }
        }

        let instances = Arc::new(InstanceManager::new(
            ManagementTestFactory(CoreProcessRuntime::new()),
            Some(tokio::runtime::Handle::current()),
        ));
        let config = TomlConfig::default();
        config.set_listeners(Vec::new());
        let instance_id = config.get_id();
        instances
            .run_network_instance(config, ConfigFileControl::STATIC_CONFIG)
            .unwrap();
        let hooks = Arc::new(BlockingRemovalHook::default());
        let management = ProcessManagement::<ManagementTestFactory>::new(
            instances.clone(),
            hooks.clone(),
            Arc::new(UnsupportedConfigFileStorage),
        );

        let deletion_management = management.clone();
        let deletion = tokio::spawn(async move {
            deletion_management
                .delete_owned_network_instances(vec![instance_id, uuid::Uuid::new_v4()])
                .await
        });
        hooks.entered.notified().await;
        assert!(instances.mutation_lock().try_lock().is_err());
        assert_eq!(
            hooks.removed.lock().unwrap().as_slice(),
            &[vec![instance_id]]
        );
        hooks.release.notify_one();

        let result = deletion.await.unwrap().unwrap();
        assert_eq!(result.removed_instance_ids, vec![instance_id]);
        assert_eq!(hooks.removed.lock().unwrap().len(), 1);

        let old_name = format!("old-{instance_id}");
        let new_name = format!("new-{instance_id}");
        let old_config = TomlConfig::default();
        old_config.set_id(instance_id);
        old_config.set_inst_name(old_name.clone());
        old_config.set_listeners(Vec::new());
        instances
            .run_network_instance(old_config, ConfigFileControl::STATIC_CONFIG)
            .unwrap();

        let mutation_guard = instances.mutation_lock().lock_owned().await;
        let deletion = management.delete_owned_network_instances_by_name(vec![old_name]);
        tokio::pin!(deletion);
        assert!(matches!(
            futures::poll!(deletion.as_mut()),
            std::task::Poll::Pending
        ));

        instances
            .delete_network_instances([instance_id])
            .await
            .unwrap();
        let new_config = TomlConfig::default();
        new_config.set_id(instance_id);
        new_config.set_inst_name(new_name.clone());
        new_config.set_listeners(Vec::new());
        instances
            .run_network_instance(new_config, ConfigFileControl::STATIC_CONFIG)
            .unwrap();

        drop(mutation_guard);
        hooks.release.notify_one();
        let result = deletion.await.unwrap();
        assert!(result.removed_instance_ids.is_empty());
        assert_eq!(
            instances
                .instance(instance_id)
                .map(|instance| instance.instance_name().to_owned())
                .as_deref(),
            Some(new_name.as_str())
        );
        assert_eq!(
            hooks.removed.lock().unwrap().as_slice(),
            &[vec![instance_id], Vec::new()]
        );
        instances
            .delete_network_instances([instance_id])
            .await
            .unwrap();

        let selection_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let selection_ran_for_call = selection_ran.clone();
        let mutation_guard = instances.mutation_lock().lock_owned().await;
        let deletion = management.delete_owned_network_instances_selected_by(move || {
            selection_ran_for_call.store(true, std::sync::atomic::Ordering::Release);
            Vec::new()
        });
        tokio::pin!(deletion);
        assert!(matches!(
            futures::poll!(deletion.as_mut()),
            std::task::Poll::Pending
        ));
        assert!(!selection_ran.load(std::sync::atomic::Ordering::Acquire));
        drop(mutation_guard);
        hooks.release.notify_one();
        deletion.await.unwrap();
        assert!(selection_ran.load(std::sync::atomic::Ordering::Acquire));
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn process_management_rpc_rolls_back_instance_and_file_on_hook_failure() {
        use std::{
            collections::HashMap,
            path::{Path, PathBuf},
            sync::Mutex as StdMutex,
        };

        use crate::{
            config::toml::TomlConfig,
            instance::manager::InstanceFactory,
            management::{
                ConfigFileControl, ConfigFilePermission, ConfigFileStorage, InstanceManager,
                InstanceMutationHooks, ProcessManagementRpc,
            },
        };
        use easytier_proto::{
            api::manage::{
                NetworkConfig, NetworkingMethod, RunNetworkInstanceRequest, WebClientService,
            },
            rpc_types::controller::BaseController,
        };

        struct ManagementTestFactory(Arc<CoreProcessRuntime>);

        impl InstanceFactory for ManagementTestFactory {
            type Instance = CoreInstance<TestHost>;
            type CreateContext = ();
            type Error = anyhow::Error;

            fn create(
                &self,
                config: TomlConfig,
                (): Self::CreateContext,
            ) -> Result<Arc<Self::Instance>, Self::Error> {
                let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
                CoreInstance::from_toml(
                    config,
                    adapters_with_process_runtime(None, Arc::new(packet_sink), self.0.clone()),
                )
            }
        }

        impl crate::management::ProcessRuntimeProvider for ManagementTestFactory {
            fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
                self.0.clone()
            }
        }

        #[derive(Default)]
        struct MemoryStorage(StdMutex<HashMap<PathBuf, Vec<u8>>>);

        #[async_trait]
        impl ConfigFileStorage for MemoryStorage {
            async fn inspect(&self, path: &Path) -> ConfigFileControl {
                ConfigFileControl::new(Some(path.to_owned()), ConfigFilePermission::default())
            }

            async fn read(&self, path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(self.0.lock().unwrap().get(path).cloned())
            }

            async fn write(&self, path: &Path, contents: &[u8]) -> anyhow::Result<()> {
                self.0
                    .lock()
                    .unwrap()
                    .insert(path.to_owned(), contents.to_vec());
                Ok(())
            }

            async fn remove(&self, path: &Path) -> anyhow::Result<()> {
                self.0.lock().unwrap().remove(path);
                Ok(())
            }
        }

        struct RejectPostRun;

        #[async_trait]
        impl InstanceMutationHooks for RejectPostRun {
            fn manages_remote_config_instances(&self) -> bool {
                true
            }

            async fn post_run_network_instance(
                &self,
                _instance_id: &uuid::Uuid,
            ) -> Result<(), String> {
                Err("rejected for rollback test".to_owned())
            }
        }

        let instances = Arc::new(InstanceManager::new(
            ManagementTestFactory(CoreProcessRuntime::new()),
            Some(tokio::runtime::Handle::current()),
        ));
        let storage = Arc::new(MemoryStorage::default());
        let instance_id = uuid::Uuid::new_v4();
        let config_path = PathBuf::from("managed-process-rpc.toml");
        let original_file = b"original configuration".to_vec();
        storage
            .0
            .lock()
            .unwrap()
            .insert(config_path.clone(), original_file.clone());
        let original = TomlConfig::default();
        original.set_id(instance_id);
        original.set_inst_name("original-instance".to_owned());
        original.set_listeners(Vec::new());
        instances
            .run_network_instance(
                original,
                ConfigFileControl::new(Some(config_path.clone()), ConfigFilePermission::default()),
            )
            .unwrap();
        let rpc = ProcessManagementRpc::<ManagementTestFactory>::new(
            instances.clone(),
            Arc::new(RejectPostRun),
            storage.clone(),
        );

        let result = rpc
            .run_network_instance(
                BaseController::default(),
                RunNetworkInstanceRequest {
                    inst_id: Some(instance_id.into()),
                    config: Some(NetworkConfig {
                        network_name: Some("replacement".to_owned()),
                        networking_method: Some(NetworkingMethod::Standalone.into()),
                        ..Default::default()
                    }),
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await;

        assert!(result.is_err());
        assert_eq!(
            instances
                .instance(instance_id)
                .map(|instance| instance.instance_name().to_owned())
                .as_deref(),
            Some("original-instance")
        );
        assert_eq!(
            storage.0.lock().unwrap().get(&config_path),
            Some(&original_file)
        );
        instances
            .delete_network_instances([instance_id])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn packet_plane_does_not_retain_core_instance() {
        let instance = build_instance(test_config("packet-plane-ownership")).unwrap();
        let weak = Arc::downgrade(&instance);
        let packet_plane = instance.packet_plane();

        drop(instance);

        assert!(weak.upgrade().is_none());
        drop(packet_plane);
    }

    #[derive(Default)]
    struct RecordingProxyService {
        start_calls: AtomicUsize,
        stop_calls: AtomicUsize,
        start_gate: Option<Arc<ProxyStartGate>>,
        #[cfg(feature = "proxy-packet")]
        destination_ingress: StdMutex<
            Option<crate::gateway::proxy::wrapped_transport::WrappedTransportDestinationIngress>,
        >,
    }

    #[derive(Default)]
    struct ProxyStartGate {
        entered: Notify,
        release: Notify,
    }

    impl RecordingProxyService {
        fn blocking() -> (Arc<Self>, Arc<ProxyStartGate>) {
            let gate = Arc::new(ProxyStartGate::default());
            (
                Arc::new(Self {
                    start_gate: Some(gate.clone()),
                    ..Default::default()
                }),
                gate,
            )
        }

        #[cfg(feature = "proxy-packet")]
        fn destination_ingress(
            &self,
        ) -> Option<crate::gateway::proxy::wrapped_transport::WrappedTransportDestinationIngress>
        {
            self.destination_ingress.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl WrappedTransportEngine for RecordingProxyService {
        async fn prepare(&self, options: WrappedTransportEngineStart) -> anyhow::Result<()> {
            self.start_calls.fetch_add(1, Ordering::Relaxed);
            #[cfg(feature = "proxy-packet")]
            {
                *self.destination_ingress.lock().unwrap() = options.destination_ingress;
            }
            #[cfg(not(feature = "proxy-packet"))]
            let _ = options;
            if let Some(gate) = &self.start_gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            Ok(())
        }

        async fn activate(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn inject_peer_datagram(
            &self,
            _role: WrappedTransportRole,
            _from_peer_id: u32,
            _payload: bytes::Bytes,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        #[cfg(feature = "proxy-packet")]
        async fn connect_source(
            &self,
            _request: crate::gateway::proxy::wrapped_transport::WrappedTransportConnect,
        ) -> anyhow::Result<Box<dyn crate::gateway::proxy::traits::TcpProxyStream>> {
            anyhow::bail!("recording engine does not open streams")
        }

        async fn stop(&self) {
            self.stop_calls.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[derive(Debug, Default)]
    struct BlockingListenerState {
        start_entered: Notify,
        drop_calls: AtomicUsize,
    }

    #[derive(Debug)]
    struct BlockingSocketListener {
        url: Url,
        state: Arc<BlockingListenerState>,
    }

    #[async_trait]
    impl SocketListener for BlockingSocketListener {
        type Accepted = AcceptedTransport<TestTcpSocket>;

        async fn listen(&mut self) -> anyhow::Result<()> {
            self.state.start_entered.notify_one();
            std::future::pending().await
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            std::future::pending().await
        }

        fn local_url(&self) -> Url {
            self.url.clone()
        }
    }

    impl Drop for BlockingSocketListener {
        fn drop(&mut self) {
            self.state.drop_calls.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct BlockingExternalListenerFactory {
        state: Arc<BlockingListenerState>,
    }

    impl ExternalListenerFactory<AcceptedTransport<TestTcpSocket>> for BlockingExternalListenerFactory {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "unix"
        }

        fn create(
            &self,
            request: ExternalListenerRequest,
        ) -> Box<dyn SocketListener<Accepted = AcceptedTransport<TestTcpSocket>>> {
            Box::new(BlockingSocketListener {
                url: request.url,
                state: self.state.clone(),
            })
        }
    }

    #[derive(Debug)]
    struct ReadySocketListener(Url);

    #[async_trait]
    impl SocketListener for ReadySocketListener {
        type Accepted = AcceptedTransport<TestTcpSocket>;

        async fn listen(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            std::future::pending().await
        }

        fn local_url(&self) -> Url {
            self.0.clone()
        }
    }

    struct ReadyExternalListenerFactory;

    impl ExternalListenerFactory<AcceptedTransport<TestTcpSocket>> for ReadyExternalListenerFactory {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "unix"
        }

        fn create(
            &self,
            request: ExternalListenerRequest,
        ) -> Box<dyn SocketListener<Accepted = AcceptedTransport<TestTcpSocket>>> {
            Box::new(ReadySocketListener(request.url))
        }
    }

    #[tokio::test]
    async fn runtime_updates_refresh_avoid_relay_preference() {
        let config = test_config("portable-runtime-update");
        let instance = build_instance(config.clone()).unwrap();

        assert!(
            !instance
                .node_snapshot()
                .await
                .feature_flags
                .avoid_relay_data
        );

        let mut enabled = runtime_snapshot(&config);
        Arc::make_mut(&mut enabled.peer).avoid_relay_data_preference = true;
        instance.update_runtime_config(enabled).await.unwrap();
        assert!(
            instance
                .node_snapshot()
                .await
                .feature_flags
                .avoid_relay_data
        );

        let mut disabled = runtime_snapshot(&config);
        Arc::make_mut(&mut disabled.peer).avoid_relay_data_preference = false;
        instance.update_runtime_config(disabled).await.unwrap();
        assert!(
            !instance
                .node_snapshot()
                .await
                .feature_flags
                .avoid_relay_data
        );
    }

    #[cfg(all(feature = "test-utils", feature = "dhcp-ipv4"))]
    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn concurrent_runtime_updates_keep_snapshot_and_derived_state_coherent() {
        let config = test_config("concurrent-runtime-update");
        let instance = build_instance(config.clone()).unwrap();
        instance.start().await.unwrap();

        let original = instance.node_snapshot().await;
        let mut full = runtime_snapshot(&config);
        full.services.dhcp_ipv4 = true;
        full.services.acl.tcp_whitelist = vec!["80".to_owned()];
        {
            let peer = Arc::make_mut(&mut full.peer);
            peer.runtime.core.node.hostname = Some("full".to_owned());
            peer.runtime.core.routes.proxy_networks =
                vec![proxy_network("192.0.2.0/24", Some("198.51.100.0/24"))];
        }
        let mut peer_update = full.clone();
        {
            let peer = Arc::make_mut(&mut peer_update.peer);
            peer.runtime.core.node.hostname = Some("peer".to_owned());
            peer.runtime.core.routes.proxy_networks =
                vec![proxy_network("203.0.113.0/24", Some("10.20.30.0/24"))];
        }

        let start = Arc::new(tokio::sync::Barrier::new(3));
        let full_update = tokio::spawn({
            let instance = instance.clone();
            let start = start.clone();
            async move {
                start.wait().await;
                instance.update_runtime_config(full).await
            }
        });
        let peer_update = tokio::spawn({
            let instance = instance.clone();
            let start = start.clone();
            async move {
                start.wait().await;
                instance.update_runtime_config(peer_update).await
            }
        });
        start.wait().await;
        full_update.await.unwrap().unwrap();
        peer_update.await.unwrap().unwrap();

        let final_config = instance.runtime_config.snapshot();
        assert!(final_config.services.dhcp_ipv4);
        assert_eq!(instance.acl_whitelist_snapshot().tcp_ports, ["80"]);
        assert_eq!(instance.acl_reload_count.load(Ordering::Relaxed), 1);
        let node = instance.node_snapshot().await;
        assert_eq!(node.peer_id, original.peer_id);
        assert_eq!(node.instance_id, original.instance_id);
        assert_eq!(
            final_config.peer.runtime.core.node.hostname.as_deref(),
            Some(node.hostname.as_str())
        );
        match node.hostname.as_str() {
            "full" => assert_eq!(
                instance
                    .proxy_cidr_table
                    .lookup_v4("198.51.100.42".parse().unwrap()),
                Some("192.0.2.42".parse().unwrap())
            ),
            "peer" => assert_eq!(
                instance
                    .proxy_cidr_table
                    .lookup_v4("10.20.30.42".parse().unwrap()),
                Some("203.0.113.42".parse().unwrap())
            ),
            hostname => panic!("unexpected final hostname: {hostname:?}"),
        }

        instance.stop().await;
    }

    #[cfg(all(feature = "test-utils", feature = "dhcp-ipv4"))]
    #[tokio::test]
    async fn active_runtime_update_skips_unchanged_and_rejects_invalid_acl() {
        let config = test_config("invalid-active-acl-update");
        let instance = build_instance(config.clone()).unwrap();
        instance.start().await.unwrap();

        let mut unrelated = runtime_snapshot(&config);
        Arc::make_mut(&mut unrelated.peer)
            .runtime
            .core
            .node
            .hostname = Some("accepted".to_owned());
        instance.update_runtime_config(unrelated).await.unwrap();
        assert_eq!(instance.acl_reload_count.load(Ordering::Relaxed), 0);
        let before = instance.node_snapshot().await;

        let mut rejected = runtime_snapshot(&config);
        rejected.services.dhcp_ipv4 = true;
        rejected.services.acl.tcp_whitelist = vec!["invalid".to_owned()];
        Arc::make_mut(&mut rejected.peer).runtime.core.node.hostname = Some("rejected".to_owned());

        let error = instance.update_runtime_config(rejected).await.unwrap_err();
        assert!(error.to_string().contains("Invalid port number"));
        assert!(!instance.runtime_config.snapshot().services.dhcp_ipv4);
        assert!(instance.acl_whitelist_snapshot().tcp_ports.is_empty());
        assert_eq!(instance.acl_reload_count.load(Ordering::Relaxed), 0);
        assert_eq!(instance.node_snapshot().await.hostname, before.hostname);
        instance.stop().await;
    }

    #[cfg(feature = "proxy-packet")]
    #[tokio::test]
    async fn runtime_core_instance_owns_connectivity_lifecycle() {
        let mut config = test_config("connectivity-lifecycle");
        config.peer.snapshot.runtime.core.routes.proxy_networks =
            vec![proxy_network("10.1.2.0/24", None)];
        let initial_peer: Url = "tcp://127.0.0.1:29999".parse().unwrap();
        config.connectivity.initial_peers = vec![initial_peer.clone()];
        let proxy = Arc::new(RecordingProxyService::default());
        let instance = build_with_engines(
            config,
            WrappedTransportEngines {
                kcp: Some(proxy.clone()),
                quic: None,
            },
        )
        .unwrap();

        assert_eq!(instance.state(), CoreInstanceState::Created);
        assert_eq!(instance.list_connectors().len(), 1);
        assert_eq!(instance.list_connectors()[0].url, initial_peer);
        instance.start().await.unwrap();
        assert_eq!(instance.state(), CoreInstanceState::Running);
        assert!(instance.is_ready());
        assert!(instance.start().await.is_err());
        assert_eq!(proxy.start_calls.load(Ordering::Relaxed), 1);

        instance.stop().await;
        instance.stop().await;
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
        assert_eq!(proxy.stop_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    #[tokio::test]
    async fn startup_plan_controls_gateway_for_initial_and_updated_config() {
        fn build(config: CoreInstanceConfig) -> (Arc<CoreInstance<TestHost>>, Arc<TestHost>) {
            let host = Arc::new(TestHost {
                reject_socks5_listener: true,
                ..Default::default()
            });
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            let adapters = adapters_with_host(host.clone(), None, Arc::new(packet_sink));
            (CoreInstance::new(config, adapters).unwrap(), host)
        }

        let mut enabled_config = test_config("gateway-enabled-by-default");
        enabled_config.connectivity.runtime.gateway.socks5_bind =
            Some("127.0.0.1:1080".parse().unwrap());
        let (enabled, _) = build(enabled_config);
        let error = enabled.start().await.unwrap_err();
        assert!(error.to_string().contains("rejected SOCKS5 listener"));
        assert_eq!(enabled.state(), CoreInstanceState::Stopped);

        let mut disabled_config = test_config("gateway-disabled-by-plan");
        disabled_config.connectivity.startup_plan.gateway = false;
        disabled_config.peer.snapshot.runtime.core.routes.ipv4 =
            Some(IpPrefix::new("10.144.0.1".parse().unwrap(), 24).unwrap());
        let (disabled, _) = build(disabled_config.clone());
        let mut updated = runtime_snapshot(&disabled_config);
        updated.services.gateway.socks5_bind = Some("127.0.0.1:1080".parse().unwrap());
        disabled.update_runtime_config(updated).await.unwrap();
        disabled.start().await.unwrap();
        assert_eq!(disabled.state(), CoreInstanceState::Running);
        let socket = disabled
            .data_plane_udp_bind(0, Duration::from_secs(1))
            .await
            .expect("startup plan must not disable the data-plane runtime");
        drop(socket);
        disabled.stop().await;
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    #[tokio::test]
    async fn failed_port_forward_start_releases_started_listeners() {
        let mut config = test_config("port-forward-start-rollback");
        config.connectivity.runtime.gateway.port_forwards = vec![
            PortForwardConfig {
                bind_addr: "127.0.0.1:18080".parse().unwrap(),
                dst_addr: "10.144.0.2:80".parse().unwrap(),
                proto: "tcp".to_owned(),
            },
            PortForwardConfig {
                bind_addr: "127.0.0.1:18081".parse().unwrap(),
                dst_addr: "10.144.0.2:81".parse().unwrap(),
                proto: "unsupported".to_owned(),
            },
        ];
        let host = Arc::new(TestHost::default());
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let adapters = adapters_with_host(host.clone(), None, Arc::new(packet_sink));
        let instance = CoreInstance::new(config, adapters).unwrap();

        let error = instance.start().await.unwrap_err();

        assert!(error.to_string().contains("unsupported protocol"));
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
        assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
    }

    #[cfg(all(feature = "management", feature = "proxy-smoltcp-stack"))]
    mod port_forward_reload {
        use super::*;
        use easytier_proto::api::config::{
            ConfigPatchAction, InstanceConfigPatch, PortForwardPatch,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::mpsc::UnboundedReceiver;

        fn forward(bind_port: u16, destination_port: u16) -> PortForwardConfig {
            PortForwardConfig {
                bind_addr: SocketAddr::from(([127, 0, 0, 1], bind_port)),
                dst_addr: SocketAddr::from(([10, 144, 0, 2], destination_port)),
                proto: "tcp".to_owned(),
            }
        }

        async fn start() -> (
            Arc<CoreInstance<TestHost>>,
            Arc<TestHost>,
            UnboundedReceiver<(SocketAddr, tokio::io::DuplexStream)>,
        ) {
            let (connections, receiver) = tokio::sync::mpsc::unbounded_channel();
            let host = Arc::new(TestHost {
                port_forward_connections: Some(connections),
                tcp_listeners: Some(Arc::new(std::sync::Mutex::new(Default::default()))),
                ..Default::default()
            });
            let config =
                TomlConfig::new_from_str("instance_name = \"port-forward-reload\"").unwrap();
            config.set_port_forwards(vec![forward(19491, 19381).into()]);
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            let instance = CoreInstance::from_toml(
                config,
                adapters_with_host(host.clone(), None, Arc::new(packet_sink)),
            )
            .unwrap();
            instance.start().await.unwrap();
            (instance, host, receiver)
        }

        async fn assert_destination(
            host: &TestHost,
            receiver: &mut UnboundedReceiver<(SocketAddr, tokio::io::DuplexStream)>,
            config: &PortForwardConfig,
        ) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
            let mut incoming = host.connect_to_listener(config.bind_addr);
            let outgoing = tokio::time::timeout(Duration::from_secs(2), async {
                let (destination, mut outgoing) = receiver.recv().await.unwrap();
                assert_eq!(destination, config.dst_addr);
                incoming.write_all(b"request").await.unwrap();
                let mut data = [0; 7];
                outgoing.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"request");
                outgoing
            })
            .await
            .expect("port forward must accept and forward to its committed destination");
            (incoming, outgoing)
        }

        fn patch(
            removed: &[PortForwardConfig],
            added: &[PortForwardConfig],
        ) -> InstanceConfigPatch {
            InstanceConfigPatch {
                port_forwards: removed
                    .iter()
                    .map(|config| (ConfigPatchAction::Remove, config))
                    .chain(added.iter().map(|config| (ConfigPatchAction::Add, config)))
                    .map(|(action, config)| PortForwardPatch {
                        action: action as i32,
                        cfg: Some(config.clone().into()),
                    })
                    .collect(),
                ..Default::default()
            }
        }

        fn persistence(fail: bool) -> RecordingConfigPatchPersistence {
            RecordingConfigPatchPersistence {
                writes: std::sync::Mutex::new(Vec::new()),
                fail: AtomicBool::new(fail),
            }
        }

        #[tokio::test]
        async fn destination_changes_reuse_listener() {
            let (instance, host, mut connections) = start().await;
            let (mut established_client, mut established_destination) =
                assert_destination(&host, &mut connections, &forward(19491, 19381)).await;
            let initial_binds = host.tcp_binds.load(Ordering::Relaxed);

            for port in [19382, 19383, 19381] {
                let config = forward(19491, port);
                let mut runtime = (*instance.runtime_config.snapshot()).clone();
                runtime.services.gateway.port_forwards = vec![config.clone()];
                instance.update_runtime_config(runtime).await.unwrap();

                assert_eq!(host.tcp_binds.load(Ordering::Relaxed), initial_binds);
                assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
                assert_destination(&host, &mut connections, &config).await;
                tokio::time::timeout(Duration::from_secs(2), async {
                    let payload = port.to_be_bytes();
                    established_client.write_all(&payload).await.unwrap();
                    let mut received = [0; 2];
                    established_destination
                        .read_exact(&mut received)
                        .await
                        .unwrap();
                    assert_eq!(received, payload);
                    established_destination.write_all(&payload).await.unwrap();
                    established_client.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, payload);
                })
                .await
                .expect("changing the destination must preserve established TCP connections");
            }
            instance.stop().await;
        }

        #[tokio::test]
        async fn failed_runtime_bind_keeps_committed_snapshot() {
            let (instance, host, mut connections) = start().await;
            let original = forward(19491, 19381);
            let rejected = forward(19492, 19382);
            *host.reject_tcp_bind.lock().unwrap() = Some(rejected.bind_addr);
            let mut runtime = (*instance.runtime_config.snapshot()).clone();
            runtime.services.gateway.port_forwards = vec![original.clone(), rejected];

            assert!(
                instance
                    .update_runtime_config(runtime.clone())
                    .await
                    .is_err()
            );
            assert_eq!(
                instance
                    .runtime_config
                    .snapshot()
                    .services
                    .gateway
                    .port_forwards,
                std::slice::from_ref(&original)
            );
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            assert_destination(&host, &mut connections, &original).await;

            *host.reject_tcp_bind.lock().unwrap() = None;
            instance.update_runtime_config(runtime).await.unwrap();
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 2);
            instance.stop().await;
        }

        #[tokio::test]
        async fn failed_patch_bind_releases_prepared_listener_and_retries() {
            let (instance, host, mut connections) = start().await;
            let original = forward(19491, 19381);
            let added = [forward(19492, 19382), forward(19493, 19383)];
            let before = instance.toml_config().unwrap().dump();
            let persistence = persistence(false);
            let patch = patch(&[], &added);
            *host.reject_tcp_bind.lock().unwrap() = Some(added[1].bind_addr);
            let initial_binds = host.tcp_binds.load(Ordering::Relaxed);

            let error =
                crate::management::apply_config_patch(&instance, patch.clone(), Some(&persistence))
                    .await
                    .unwrap_err();

            assert!(error.to_string().contains("test host rejected TCP bind"));
            assert_eq!(host.tcp_binds.load(Ordering::Relaxed), initial_binds + 2);
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            assert_eq!(instance.toml_config().unwrap().dump(), before);
            assert_eq!(
                instance
                    .runtime_config
                    .snapshot()
                    .services
                    .gateway
                    .port_forwards,
                std::slice::from_ref(&original)
            );
            assert!(persistence.writes.lock().unwrap().is_empty());
            assert_destination(&host, &mut connections, &original).await;

            *host.reject_tcp_bind.lock().unwrap() = None;
            crate::management::apply_config_patch(&instance, patch, Some(&persistence))
                .await
                .unwrap();
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 3);
            assert_eq!(persistence.writes.lock().unwrap().len(), 1);
            for config in &added {
                assert_destination(&host, &mut connections, config).await;
            }
            instance.stop().await;
        }

        #[tokio::test]
        async fn failed_patch_persistence_keeps_destination_and_releases_prepared_listener() {
            let (instance, host, mut connections) = start().await;
            let original = forward(19491, 19381);
            let replacement = forward(19491, 19382);
            let added = forward(19492, 19383);
            let before = instance.toml_config().unwrap().dump();
            let persistence = persistence(true);
            let patch = patch(
                std::slice::from_ref(&original),
                &[replacement.clone(), added.clone()],
            );

            let error =
                crate::management::apply_config_patch(&instance, patch.clone(), Some(&persistence))
                    .await
                    .unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("injected config persistence failure")
            );
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            assert_eq!(instance.toml_config().unwrap().dump(), before);
            assert_eq!(
                instance
                    .runtime_config
                    .snapshot()
                    .services
                    .gateway
                    .port_forwards,
                std::slice::from_ref(&original)
            );
            assert!(persistence.writes.lock().unwrap().is_empty());
            assert_destination(&host, &mut connections, &original).await;

            persistence.fail.store(false, Ordering::Relaxed);
            crate::management::apply_config_patch(&instance, patch, Some(&persistence))
                .await
                .unwrap();
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 2);
            assert_eq!(persistence.writes.lock().unwrap().len(), 1);
            assert_destination(&host, &mut connections, &replacement).await;
            assert_destination(&host, &mut connections, &added).await;
            instance.stop().await;
        }

        #[tokio::test]
        async fn removed_listener_can_be_rebound_immediately() {
            let (instance, host, mut connections) = start().await;
            let original = (*instance.runtime_config.snapshot()).clone();
            let mut empty = original.clone();
            empty.services.gateway.port_forwards.clear();

            instance.update_runtime_config(empty).await.unwrap();
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
            instance.update_runtime_config(original).await.unwrap();
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            assert_destination(&host, &mut connections, &forward(19491, 19381)).await;
            instance.stop().await;
        }
    }

    #[cfg(feature = "proxy-packet")]
    #[tokio::test]
    async fn runtime_core_instance_owns_wrapped_transport_source_nat() {
        let mut config = test_config("wrapped-source");
        config.peer.snapshot.flags.enable_kcp_proxy = true;
        config.peer.snapshot.flags.disable_kcp_input = true;
        let engine = Arc::new(RecordingProxyService::default());
        let instance = build_with_engines(
            config,
            WrappedTransportEngines {
                kcp: Some(engine.clone()),
                quic: None,
            },
        )
        .unwrap();

        instance.start().await.unwrap();
        assert!(
            instance.wrapped_transport_is_started(
                WrappedTransportKind::Kcp,
                WrappedTransportRole::Source,
            )
        );
        assert!(
            instance
                .wrapped_tcp_proxy_entry_snapshots(
                    WrappedTransportKind::Kcp,
                    WrappedTransportRole::Source,
                )
                .is_empty()
        );

        instance.stop().await;
        assert!(
            !instance.wrapped_transport_is_started(
                WrappedTransportKind::Kcp,
                WrappedTransportRole::Source,
            )
        );
        assert_eq!(engine.stop_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "proxy-packet")]
    #[tokio::test]
    async fn runtime_core_instance_owns_wrapped_transport_destination_sessions() {
        let mut config = test_config("wrapped-destination");
        config.peer.snapshot.flags.enable_kcp_proxy = false;
        config.peer.snapshot.flags.disable_kcp_input = false;
        config.peer.snapshot.runtime.core.routes.proxy_networks =
            vec![proxy_network("10.1.0.0/24", None)];
        let engine = Arc::new(RecordingProxyService::default());
        let (connections, mut connection_receiver) = tokio::sync::mpsc::unbounded_channel();
        let host = Arc::new(TestHost {
            proxy_nat_connections: Some(connections),
            ..Default::default()
        });
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters_with_host(host, None, Arc::new(packet_sink));
        adapters.wrapped_transports = WrappedTransportEngines {
            kcp: Some(engine.clone()),
            quic: None,
        };
        let instance = CoreInstance::new(config, adapters).unwrap();

        instance.start().await.unwrap();
        assert!(instance.wrapped_transport_is_started(
            WrappedTransportKind::Kcp,
            WrappedTransportRole::Destination,
        ));

        let destination: SocketAddr = "10.1.0.5:20100".parse().unwrap();
        let ingress = engine
            .destination_ingress()
            .expect("core should inject a destination ingress");
        let (core_stream, peer_stream) = tokio::io::duplex(1024);
        ingress
            .submit(
                crate::gateway::proxy::wrapped_transport::WrappedTransportAcceptedStream {
                    src_peer_id: 2,
                    src: "10.0.0.2:40000".parse().unwrap(),
                    dst: destination,
                    initial_acl_packet_size: 16,
                    stream: Box::new(core_stream),
                },
            )
            .await
            .unwrap();
        let (connected_destination, destination_stream) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            connection_receiver.recv(),
        )
        .await
        .expect("core should request the destination socket")
        .unwrap();
        assert_eq!(connected_destination, destination);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let entries = instance.wrapped_tcp_proxy_entry_snapshots(
                    WrappedTransportKind::Kcp,
                    WrappedTransportRole::Destination,
                );
                if entries.iter().any(|entry| {
                    entry.state
                        == crate::gateway::proxy::tcp_proxy_engine::TcpNatEntryState::Connected
                }) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("core should own the connected destination entry");

        drop(peer_stream);
        drop(destination_stream);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !instance
                .wrapped_tcp_proxy_entry_snapshots(
                    WrappedTransportKind::Kcp,
                    WrappedTransportRole::Destination,
                )
                .is_empty()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed destination entry should be removed");

        let (core_stream, _blocked_peer_stream) = tokio::io::duplex(1024);
        ingress
            .submit(
                crate::gateway::proxy::wrapped_transport::WrappedTransportAcceptedStream {
                    src_peer_id: 2,
                    src: "10.0.0.2:40001".parse().unwrap(),
                    dst: destination,
                    initial_acl_packet_size: 16,
                    stream: Box::new(core_stream),
                },
            )
            .await
            .unwrap();
        let (connected_destination, _blocked_destination_stream) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            connection_receiver.recv(),
        )
        .await
        .expect("second destination session should request a socket")
        .unwrap();
        assert_eq!(connected_destination, destination);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while instance
                .wrapped_tcp_proxy_entry_snapshots(
                    WrappedTransportKind::Kcp,
                    WrappedTransportRole::Destination,
                )
                .is_empty()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("blocked destination session should be visible");

        tokio::time::timeout(std::time::Duration::from_secs(2), instance.stop())
            .await
            .expect("stop should cancel core-owned destination sessions");
        assert!(
            instance
                .wrapped_tcp_proxy_entry_snapshots(
                    WrappedTransportKind::Kcp,
                    WrappedTransportRole::Destination,
                )
                .is_empty()
        );
        assert!(
            ingress
                .submit(
                    crate::gateway::proxy::wrapped_transport::WrappedTransportAcceptedStream {
                        src_peer_id: 2,
                        src: "10.0.0.2:40002".parse().unwrap(),
                        dst: destination,
                        initial_acl_packet_size: 16,
                        stream: Box::new(tokio::io::duplex(64).0),
                    },
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn runtime_core_instance_owns_the_transport_proxy_cidr_table() {
        let mut config = test_config("transport-proxy-cidr");
        config.connectivity.runtime.proxy.forward_by_system = true;
        config.peer.snapshot.runtime.core.routes.proxy_networks =
            vec![proxy_network("192.0.2.0/24", Some("198.51.100.0/24"))];
        let mut updated = runtime_snapshot(&config);
        let proxy = Arc::new(RecordingProxyService::default());
        let instance = build_with_engines(
            config,
            WrappedTransportEngines {
                kcp: Some(proxy.clone()),
                quic: None,
            },
        )
        .unwrap();

        assert_eq!(instance.node_snapshot().await.proxy_networks.len(), 1);
        instance.start().await.unwrap();
        assert_eq!(proxy.start_calls.load(Ordering::Relaxed), 1);

        Arc::make_mut(&mut updated.peer)
            .runtime
            .core
            .routes
            .proxy_networks = vec![proxy_network("203.0.113.0/24", Some("10.20.30.0/24"))];
        instance.update_runtime_config(updated).await.unwrap();
        let proxy_networks = instance.node_snapshot().await.proxy_networks;
        assert_eq!(proxy_networks.len(), 1);
        assert_eq!(
            proxy_networks[0].real.address,
            "203.0.113.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            proxy_networks[0].mapped.as_ref().unwrap().address,
            "10.20.30.0".parse::<IpAddr>().unwrap()
        );

        instance.stop().await;
        assert!(instance.start().await.is_err());
        assert_eq!(proxy.stop_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn runtime_core_rejects_invalid_acl_runtime_snapshot() {
        let config = test_config("explicit-acl");
        let instance = build_instance(config.clone()).unwrap();
        assert_eq!(instance.acl_whitelist_snapshot(), Default::default());

        let mut updated = runtime_snapshot(&config);
        updated.services.acl.tcp_whitelist = vec!["invalid".to_owned()];
        let error = instance.update_runtime_config(updated).await.unwrap_err();
        assert!(error.to_string().contains("Invalid port number"));
        assert!(instance.acl_whitelist_snapshot().tcp_ports.is_empty());
        instance.start().await.unwrap();
        instance.stop().await;
    }

    #[cfg(feature = "proxy-packet")]
    mod dynamic_packet_proxy {
        use std::net::Ipv4Addr;

        use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, IpProtocol, Ipv4Packet};

        use super::*;
        use crate::{
            gateway::proxy::icmp_host::{IcmpProxyHost, IcmpProxySocket, ProxyRuntimeError},
            packet::{PacketType, ZCPacket},
        };

        struct RecordingIcmpHost {
            opens: AtomicUsize,
            requests: tokio::sync::mpsc::UnboundedSender<Ipv4Addr>,
        }

        #[async_trait]
        impl IcmpProxyHost for RecordingIcmpHost {
            async fn open_icmp_v4(
                &self,
                _context: SocketContext,
            ) -> Result<Arc<dyn IcmpProxySocket>, ProxyRuntimeError> {
                self.opens.fetch_add(1, Ordering::Relaxed);
                Ok(Arc::new(self.requests.clone()))
            }
        }

        #[async_trait]
        impl IcmpProxySocket for tokio::sync::mpsc::UnboundedSender<Ipv4Addr> {
            async fn send(
                &self,
                destination: Ipv4Addr,
                _packet: &[u8],
            ) -> Result<(), ProxyRuntimeError> {
                self.send(destination).unwrap();
                Ok(())
            }

            async fn recv(&self) -> Result<(IpAddr, Vec<u8>), ProxyRuntimeError> {
                std::future::pending().await
            }
        }

        fn echo_request(source_peer: u32, destination_peer: u32) -> ZCPacket {
            let mut bytes = [0_u8; 28];
            let mut icmp = Icmpv4Packet::new_unchecked(&mut bytes[20..]);
            icmp.set_msg_type(Icmpv4Message::EchoRequest);
            icmp.set_echo_ident(7);
            icmp.set_echo_seq_no(1);
            icmp.fill_checksum();
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ipv4.set_version(4);
            ipv4.set_header_len(20);
            ipv4.set_total_len(28);
            ipv4.set_hop_limit(64);
            ipv4.set_next_header(IpProtocol::Icmp);
            ipv4.set_src_addr("10.0.0.2".parse().unwrap());
            ipv4.set_dst_addr("198.51.100.42".parse().unwrap());
            ipv4.fill_checksum();
            let mut packet = ZCPacket::new_with_payload(&bytes);
            packet.fill_peer_manager_hdr(source_peer, destination_peer, PacketType::Data as u8);
            packet
        }

        #[tokio::test]
        async fn first_dynamic_proxy_network_starts_forwarding_and_reuses_resources() {
            let mut config = test_config("dynamic-packet-proxy");
            config.peer.snapshot.runtime.core.routes.ipv4 = Some(IpPrefix {
                address: "10.0.0.1".parse().unwrap(),
                prefix_len: 24,
            });
            let mut updated = runtime_snapshot(&config);
            let host = Arc::new(TestHost::default());
            let (packet_sink, mut packets) = tokio::sync::mpsc::channel(16);
            let (requests, mut destinations) = tokio::sync::mpsc::unbounded_channel();
            let icmp_host = Arc::new(RecordingIcmpHost {
                opens: AtomicUsize::new(0),
                requests,
            });
            let mut adapters = adapters_with_host(host.clone(), None, Arc::new(packet_sink));
            adapters.icmp_proxy_host = Some(icmp_host.clone());
            let instance = CoreInstance::new(config.clone(), adapters).unwrap();
            config
                .peer
                .snapshot
                .runtime
                .core
                .routes
                .ipv4
                .as_mut()
                .unwrap()
                .address = "10.0.0.2".parse().unwrap();
            let source = build_instance(config).unwrap();
            instance.start().await.unwrap();
            source.start().await.unwrap();
            assert_eq!(host.tcp_binds.load(Ordering::Relaxed), 0);
            assert_eq!(icmp_host.opens.load(Ordering::Relaxed), 0);

            let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (client_result, server_result) = tokio::join!(
                source.peer_manager.add_client_tunnel(client),
                instance.peer_manager.add_tunnel_as_server(server),
            );
            client_result.unwrap();
            server_result.unwrap();

            let send = || async {
                source
                    .peer_manager
                    .send_msg_for_proxy(
                        echo_request(source.peer_id(), instance.peer_id()),
                        instance.peer_id(),
                    )
                    .await
                    .unwrap();
            };
            send().await;
            tokio::time::timeout(Duration::from_secs(5), packets.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(icmp_host.opens.load(Ordering::Relaxed), 0);

            Arc::make_mut(&mut updated.peer)
                .runtime
                .core
                .routes
                .proxy_networks = vec![proxy_network("192.0.2.0/24", Some("198.51.100.0/24"))];
            instance
                .update_runtime_config(updated.clone())
                .await
                .unwrap();
            assert_eq!(host.tcp_binds.load(Ordering::Relaxed), 1);
            assert_eq!(icmp_host.opens.load(Ordering::Relaxed), 0);
            send().await;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), destinations.recv())
                    .await
                    .unwrap(),
                Some("192.0.2.42".parse().unwrap()),
            );

            let mut removed = updated.clone();
            Arc::make_mut(&mut removed.peer)
                .runtime
                .core
                .routes
                .proxy_networks
                .clear();
            instance.update_runtime_config(removed).await.unwrap();
            send().await;
            tokio::time::timeout(Duration::from_secs(5), packets.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(destinations.try_recv().is_err());

            instance.update_runtime_config(updated).await.unwrap();
            send().await;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), destinations.recv())
                    .await
                    .unwrap(),
                Some("192.0.2.42".parse().unwrap()),
            );
            assert_eq!(host.tcp_binds.load(Ordering::Relaxed), 1);
            assert_eq!(icmp_host.opens.load(Ordering::Relaxed), 1);
            source.stop().await;
            instance.stop().await;
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
        }

        #[tokio::test]
        async fn dynamic_proxy_start_respects_instance_state_and_system_forwarding() {
            for forward_by_system in [false, true] {
                let mut config = test_config("dynamic-proxy-start-policy");
                config.connectivity.runtime.proxy.forward_by_system = forward_by_system;
                let mut updated = runtime_snapshot(&config);
                let host = Arc::new(TestHost::default());
                let (packet_sink, _packets) = tokio::sync::mpsc::channel(16);
                let instance = CoreInstance::new(
                    config,
                    adapters_with_host(host.clone(), None, Arc::new(packet_sink)),
                )
                .unwrap();
                Arc::make_mut(&mut updated.peer)
                    .runtime
                    .core
                    .routes
                    .proxy_networks = vec![proxy_network("192.0.2.0/24", None)];
                instance
                    .update_runtime_config(updated.clone())
                    .await
                    .unwrap();
                assert_eq!(host.tcp_binds.load(Ordering::Relaxed), 0);
                instance.start().await.unwrap();
                instance.update_runtime_config(updated).await.unwrap();
                assert_eq!(
                    host.tcp_binds.load(Ordering::Relaxed),
                    usize::from(!forward_by_system),
                );
                instance.stop().await;
            }
        }

        #[tokio::test]
        async fn dynamic_proxy_start_reports_bind_failure_and_allows_retry() {
            let config = test_config("dynamic-proxy-start-failure");
            let mut updated = runtime_snapshot(&config);
            let host = Arc::new(TestHost::default());
            *host.reject_tcp_bind.lock().unwrap() = Some("0.0.0.0:20000".parse().unwrap());
            let (packet_sink, _packets) = tokio::sync::mpsc::channel(16);
            let instance = CoreInstance::new(
                config,
                adapters_with_host(host.clone(), None, Arc::new(packet_sink)),
            )
            .unwrap();
            instance.start().await.unwrap();
            Arc::make_mut(&mut updated.peer)
                .runtime
                .core
                .routes
                .proxy_networks = vec![proxy_network("192.0.2.0/24", None)];
            let error = instance
                .update_runtime_config(updated.clone())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("test host rejected TCP bind"));
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
            // Configuration publication precedes resource startup. Retrying the
            // same update must activate the already published proxy network.
            assert_eq!(instance.node_snapshot().await.proxy_networks.len(), 1);
            *host.reject_tcp_bind.lock().unwrap() = None;
            instance.update_runtime_config(updated).await.unwrap();
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            instance.stop().await;
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
        }

        #[tokio::test]
        async fn cancelled_dynamic_proxy_start_allows_retry() {
            let config = test_config("dynamic-proxy-start-cancelled");
            let mut updated = runtime_snapshot(&config);
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let host = Arc::new(TestHost {
                tcp_bind_gate: Some(gate.clone()),
                ..Default::default()
            });
            let (packet_sink, _packets) = tokio::sync::mpsc::channel(16);
            let instance = CoreInstance::new(
                config,
                adapters_with_host(host.clone(), None, Arc::new(packet_sink)),
            )
            .unwrap();
            instance.start().await.unwrap();
            Arc::make_mut(&mut updated.peer)
                .runtime
                .core
                .routes
                .proxy_networks = vec![proxy_network("192.0.2.0/24", None)];
            let update = tokio::spawn({
                let instance = instance.clone();
                let updated = updated.clone();
                async move { instance.update_runtime_config(updated).await }
            });
            tokio::time::timeout(Duration::from_secs(5), async {
                while host.tcp_binds.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            update.abort();
            assert!(update.await.unwrap_err().is_cancelled());
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);

            gate.add_permits(1);
            instance.update_runtime_config(updated).await.unwrap();
            assert_eq!(host.tcp_binds.load(Ordering::Relaxed), 2);
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            instance.stop().await;
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn dynamic_proxy_start_uses_instance_executor_after_caller_runtime_exits() {
            struct ExecutorRuntimeHost(tokio::runtime::Handle);

            #[async_trait]
            impl InstanceRuntimeHost for ExecutorRuntimeHost {
                fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
                    Some(self.0.clone())
                }

                async fn prepare(
                    &self,
                    _packet_plane: Arc<CorePacketPlane>,
                ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
                    Ok(None)
                }

                async fn shutdown(&self) {}
            }

            let executor = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let caller = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let host = Arc::new(TestHost::default());
            let config = test_config("dynamic-proxy-executor");
            let mut updated = runtime_snapshot(&config);
            let instance = {
                let _runtime = executor.enter();
                let (packet_sink, _packets) = tokio::sync::mpsc::channel(16);
                let mut adapters = adapters_with_host(host.clone(), None, Arc::new(packet_sink));
                adapters.instance_runtime =
                    Arc::new(ExecutorRuntimeHost(executor.handle().clone()));
                CoreInstance::new(config, adapters).unwrap()
            };
            caller.block_on(async {
                instance.start().await.unwrap();
                assert_eq!(host.tcp_binds.load(Ordering::Relaxed), 0);
                Arc::make_mut(&mut updated.peer)
                    .runtime
                    .core
                    .routes
                    .proxy_networks = vec![proxy_network("192.0.2.0/24", None)];
                instance.update_runtime_config(updated).await.unwrap();
            });
            drop(caller);

            assert_eq!(
                *host.tcp_bind_runtime.lock().unwrap(),
                Some(executor.handle().id()),
            );
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 1);
            executor.block_on(instance.stop());
            assert_eq!(host.active_tcp_listeners.load(Ordering::Relaxed), 0);
        }
    }

    #[cfg(feature = "dhcp-ipv4")]
    #[tokio::test]
    async fn runtime_core_accepts_explicit_dhcp_runtime_snapshot() {
        let config = test_config("explicit-dhcp");
        let instance = build_instance(config.clone()).unwrap();
        let mut updated = runtime_snapshot(&config);
        updated.services.dhcp_ipv4 = true;
        instance.update_runtime_config(updated).await.unwrap();
        let error = instance.start().await.unwrap_err();
        assert!(error.to_string().contains("no host adapter was provided"));
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
    }

    #[cfg(feature = "public-ipv6-provider")]
    #[tokio::test]
    async fn runtime_core_accepts_explicit_public_ipv6_runtime_snapshot() {
        let config = test_config("explicit-public-ipv6");
        let instance = build_instance(config.clone()).unwrap();
        let mut updated = runtime_snapshot(&config);
        updated.services.public_ipv6_provider.provider_enabled = true;
        updated.services.public_ipv6_provider.provider_supported = true;
        updated.services.public_ipv6_provider.configured_prefix =
            Some("fd00::/64".parse().unwrap());
        instance.update_runtime_config(updated).await.unwrap();

        let error = instance.start().await.unwrap_err();
        assert!(error.to_string().contains("not a valid global unicast"));
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
    }

    #[cfg(not(feature = "proxy-packet"))]
    #[test]
    fn runtime_core_rejects_packet_proxy_requests_when_unavailable() {
        let mut config = test_config("packet-proxy-unavailable");
        config.connectivity.runtime.proxy.enable_exit_node = true;

        let error = match build_instance(config) {
            Ok(_) => panic!("packet proxy request unexpectedly succeeded"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("does not include packet proxy services")
        );
    }

    #[cfg(not(feature = "proxy-smoltcp-stack"))]
    #[tokio::test]
    async fn runtime_core_rejects_unavailable_gateway_updates() {
        let config = test_config("smoltcp-gateway-update-unavailable");
        let instance = build_instance(config.clone()).unwrap();
        let mut updated = runtime_snapshot(&config);
        updated.services.gateway.socks5_bind = Some("127.0.0.1:1080".parse().unwrap());

        let error = instance.update_runtime_config(updated).await.unwrap_err();

        assert!(
            error
                .to_string()
                .contains("does not include the smoltcp gateway")
        );
    }

    #[tokio::test]
    async fn stopping_while_transport_proxy_starts_rolls_back_once() {
        let mut config = test_config("blocking-transport-proxy");
        config.connectivity.runtime.proxy.forward_by_system = true;
        config.peer.snapshot.runtime.core.routes.proxy_networks =
            vec![proxy_network("10.1.2.0/24", None)];
        config.connectivity.initial_peers = vec!["tcp://127.0.0.1:29998".parse().unwrap()];
        let (proxy, start_gate) = RecordingProxyService::blocking();
        let instance = build_with_engines(
            config,
            WrappedTransportEngines {
                kcp: Some(proxy.clone()),
                quic: None,
            },
        )
        .unwrap();

        let start_task = tokio::spawn({
            let instance = instance.clone();
            async move { instance.start().await }
        });
        start_gate.entered.notified().await;
        let stop_task = tokio::spawn({
            let instance = instance.clone();
            async move { instance.stop().await }
        });
        while !instance.cancel.is_cancelled() {
            tokio::task::yield_now().await;
        }

        assert!(start_task.await.unwrap().is_err());
        stop_task.await.unwrap();
        assert_eq!(instance.list_connectors().len(), 1);
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
        assert!(!instance.is_ready());
        assert_eq!(proxy.start_calls.load(Ordering::Relaxed), 1);
        assert_eq!(proxy.stop_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn start_serializes_runtime_updates() {
        let mut config = test_config("serialized-start");
        config.connectivity.runtime.proxy.forward_by_system = true;
        config.peer.snapshot.runtime.core.routes.proxy_networks =
            vec![proxy_network("10.1.4.0/24", None)];
        let mut updated = runtime_snapshot(&config);
        Arc::make_mut(&mut updated.peer).runtime.core.node.hostname =
            Some("updated-after-start".to_owned());
        let (proxy, start_gate) = RecordingProxyService::blocking();
        let instance = build_with_engines(
            config,
            WrappedTransportEngines {
                kcp: Some(proxy),
                quic: None,
            },
        )
        .unwrap();

        let start = tokio::spawn({
            let instance = instance.clone();
            async move { instance.start().await }
        });
        start_gate.entered.notified().await;

        let update = instance.update_runtime_config(updated);
        tokio::pin!(update);
        assert!(matches!(
            futures::poll!(update.as_mut()),
            std::task::Poll::Pending
        ));

        start_gate.release.notify_one();
        start.await.unwrap().unwrap();
        update.await.unwrap();
        assert_eq!(
            instance.node_snapshot().await.hostname,
            "updated-after-start"
        );
        instance.stop().await;
    }

    #[tokio::test]
    async fn aborting_start_stops_partial_runtime() {
        let mut config = test_config("aborted-start");
        config.connectivity.runtime.proxy.forward_by_system = true;
        config.peer.snapshot.runtime.core.routes.proxy_networks =
            vec![proxy_network("10.1.3.0/24", None)];
        let (proxy, start_gate) = RecordingProxyService::blocking();
        let instance = build_with_engines(
            config,
            WrappedTransportEngines {
                kcp: Some(proxy.clone()),
                quic: None,
            },
        )
        .unwrap();

        let start = tokio::spawn({
            let instance = instance.clone();
            async move { instance.start().await }
        });
        start_gate.entered.notified().await;
        start.abort();
        assert!(start.await.unwrap_err().is_cancelled());

        tokio::time::timeout(Duration::from_secs(2), async {
            while instance.state() != CoreInstanceState::Stopped {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborted activation should recover the instance");
        assert!(!instance.is_ready());
        assert_eq!(proxy.start_calls.load(Ordering::Relaxed), 1);
        assert_eq!(proxy.stop_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn invalid_initial_peer_fails_during_construction() {
        let mut config = test_config("invalid-initial-peer");
        config.connectivity.initial_peers =
            vec!["unsupported://peer.example:1234".parse().unwrap()];

        let error = build_instance(config)
            .err()
            .expect("invalid initial peer should fail construction");
        assert!(
            error
                .to_string()
                .contains("unsupported core manual connector URL"),
            "unexpected construction error: {error:#}"
        );
    }

    #[tokio::test]
    async fn runtime_core_instances_keep_lifecycle_and_connectors_isolated() {
        let instance_a = build_instance(test_config("instance-a")).unwrap();
        let instance_b = build_instance(test_config("instance-b")).unwrap();
        let connector_a: Url = "tcp://127.0.0.1:21001".parse().unwrap();
        let connector_b: Url = "udp://127.0.0.1:21002".parse().unwrap();

        instance_a.add_connector(connector_a.clone()).unwrap();
        instance_b.add_connector(connector_b.clone()).unwrap();
        assert_eq!(instance_a.list_connectors()[0].url, connector_a);
        assert_eq!(instance_b.list_connectors()[0].url, connector_b);
        instance_a.clear_connectors();
        instance_b.clear_connectors();

        let (start_a, start_b) = tokio::join!(instance_a.start(), instance_b.start());
        start_a.unwrap();
        start_b.unwrap();
        assert_eq!(instance_a.state(), CoreInstanceState::Running);
        assert_eq!(instance_b.state(), CoreInstanceState::Running);

        instance_a.stop().await;
        assert_eq!(instance_a.state(), CoreInstanceState::Stopped);
        assert_eq!(instance_b.state(), CoreInstanceState::Running);
        instance_b.stop().await;
        assert_eq!(instance_b.state(), CoreInstanceState::Stopped);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_cancels_pending_listener_start() {
        let state = Arc::new(BlockingListenerState::default());
        let mut config = test_config("pending-listener");
        config.connectivity.listeners = Some(ListenerRuntimeConfig::new(
            vec!["unix:///tmp/easytier-pending-listener".parse().unwrap()],
            false,
            SocketContext::default(),
        ));
        let instance = build_with_engines_and_listener(
            config,
            WrappedTransportEngines::default(),
            Some(Arc::new(BlockingExternalListenerFactory {
                state: state.clone(),
            })),
        )
        .unwrap();
        let start_instance = instance.clone();
        let start_task =
            AbortOnDropHandle::new(tokio::spawn(async move { start_instance.start().await }));
        let start_result = tokio::time::timeout(Duration::from_secs(1), async {
            state.start_entered.notified().await;
            instance.stop().await;
            start_task.await.unwrap()
        })
        .await
        .expect("listener cancellation should complete promptly");

        assert!(start_result.is_err());
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
        assert_eq!(state.drop_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn foreign_direct_rpc_tracks_running_listeners() {
        use crate::{
            connectivity::direct::DirectConnectorRpcHandler,
            proto::{
                peer_rpc::{DirectConnectorRpc, GetIpListRequest},
                rpc_types::controller::BaseController,
            },
        };

        let mut config = test_config("foreign-listeners");
        config.connectivity.listeners = Some(ListenerRuntimeConfig::new(
            vec!["tcp://0.0.0.0:0".parse().unwrap()],
            false,
            SocketContext::default(),
        ));
        let instance = build_instance(config).unwrap();
        let handler = DirectConnectorRpcHandler::new_for_foreign_network_with_stun(
            Arc::new(TestHost::default()),
            instance.running_listeners.clone(),
            SocketContext::default(),
            None,
        );
        let advertised_listeners = || async {
            handler
                .get_ip_list(BaseController::default(), GetIpListRequest {})
                .await
                .unwrap()
                .listeners
                .into_iter()
                .map(Url::from)
                .collect::<Vec<_>>()
        };

        assert!(advertised_listeners().await.is_empty());
        instance.start().await.unwrap();
        assert!(
            instance
                .running_listeners()
                .contains(&"tcp://0.0.0.0:20000".parse().unwrap())
        );
        assert_eq!(advertised_listeners().await, instance.running_listeners());
        instance.stop().await;
        assert!(advertised_listeners().await.is_empty());
    }

    #[tokio::test]
    async fn external_listener_uses_core_running_listener_registry() {
        let external_url: Url = "unix:///tmp/easytier-external-listener-test"
            .parse()
            .unwrap();
        let mut config = test_config("external-listener-registry");
        config.connectivity.listeners = Some(ListenerRuntimeConfig::new(
            vec![external_url.clone()],
            false,
            SocketContext::default(),
        ));
        let instance = build_with_engines_and_listener(
            config,
            WrappedTransportEngines::default(),
            Some(Arc::new(ReadyExternalListenerFactory)),
        )
        .unwrap();

        instance.start().await.unwrap();
        let running = instance.running_listeners();
        assert_eq!(running.len(), 2);
        assert!(running.iter().any(|url| url.scheme() == "ring"));
        assert!(running.contains(&external_url));
        assert_eq!(instance.node_snapshot().await.listeners, running);

        instance.stop().await;
        assert!(instance.running_listeners().is_empty());
    }

    #[tokio::test]
    async fn inbound_only_uses_host_registered_listener_lifecycle() {
        let external_url: Url = "unix:///tmp/easytier-host-listener-test".parse().unwrap();
        let mut config = test_config("host-listener");
        config.connectivity.startup_plan.connectivity = CoreConnectivityMode::InboundOnly;
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters(
            Some(Arc::new(ReadyExternalListenerFactory)),
            Arc::new(packet_sink),
        );
        adapters
            .host_listener_registrations
            .push(ExternalListenerRequest {
                url: external_url.clone(),
                socket_context: SocketContext::default(),
            });
        let instance = CoreInstance::new(config, adapters).unwrap();

        assert!(
            instance
                .add_connector("tcp://127.0.0.1:11010".parse().unwrap())
                .is_err()
        );
        instance.start().await.unwrap();
        assert!(instance.running_listeners().contains(&external_url));

        instance.stop().await;
        assert!(instance.running_listeners().is_empty());
    }

    #[tokio::test]
    async fn inbound_only_rejects_initial_peers() {
        let mut config = test_config("inbound-only-peer");
        config.connectivity.startup_plan.connectivity = CoreConnectivityMode::InboundOnly;
        config
            .connectivity
            .initial_peers
            .push("tcp://127.0.0.1:11010".parse().unwrap());

        let Err(error) = build_instance(config) else {
            panic!("inbound-only instance accepted an outbound peer");
        };
        assert!(
            error
                .to_string()
                .contains("inbound-only connectivity does not support outbound peers"),
            "unexpected construction error: {error:#}"
        );
    }

    #[tokio::test]
    async fn outbound_only_ignores_configured_and_host_registered_listeners() {
        let configured_url: Url = "unix:///tmp/easytier-outbound-configured-listener"
            .parse()
            .unwrap();
        let host_url: Url = "unix:///tmp/easytier-outbound-host-listener"
            .parse()
            .unwrap();
        let mut config = test_config("outbound-only-listeners");
        config.connectivity.startup_plan.connectivity = CoreConnectivityMode::OutboundOnly;
        config.connectivity.listeners = Some(ListenerRuntimeConfig::new(
            vec![configured_url],
            false,
            SocketContext::default(),
        ));
        let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
        let mut adapters = adapters(
            Some(Arc::new(ReadyExternalListenerFactory)),
            Arc::new(packet_sink),
        );
        adapters
            .host_listener_registrations
            .push(ExternalListenerRequest {
                url: host_url,
                socket_context: SocketContext::default(),
            });
        let instance = CoreInstance::new(config, adapters).unwrap();

        instance.start().await.unwrap();
        assert!(instance.running_listeners().is_empty());

        instance.stop().await;
    }
}
