use std::sync::Arc;

#[cfg(feature = "tun")]
use tokio::sync::Mutex;

#[cfg(any(feature = "management-rpc", test))]
use easytier_core::instance::manager::InstanceManager;
#[cfg(feature = "management-rpc")]
use easytier_core::management::ProcessRuntimeProvider;
use easytier_core::{
    config::toml::{ConfigLoader as _, TomlConfig},
    instance::{CoreInstance, manager::InstanceFactory},
    process_runtime::CoreProcessRuntime,
};

use crate::common::global_ctx::EventBusSubscriber;

#[cfg(feature = "tun")]
use super::shared_virtual_nic::{ArcSharedVirtualNicRegistry, SharedVirtualNicRegistry};
use super::{
    composition::compose_native_core_instance, external_transport::NativeExternalTransport,
    host::NativeInstanceHost, runtime_executor::NativeInstanceExecutor,
    runtime_host::NativeInstanceRuntimeHost,
};

pub type NativeCoreInstance = CoreInstance<NativeInstanceHost>;
#[cfg(all(feature = "management-rpc", feature = "tun"))]
mod mobile_tun;
#[cfg(all(feature = "management-rpc", feature = "tun"))]
pub use mobile_tun::MobileTunConfig;
#[cfg(all(feature = "management-rpc", feature = "tun", mobile))]
pub use mobile_tun::{attach_mobile_tun_fd, get_mobile_tun_config};
#[cfg(feature = "management-rpc")]
pub type NativeInstanceManager = InstanceManager<NativeInstanceFactory>;
#[cfg(feature = "management")]
pub type NativeProcessManagement =
    easytier_core::management::ProcessManagement<NativeInstanceFactory>;

#[cfg(feature = "management-rpc")]
pub fn native_instance_manager() -> NativeInstanceManager {
    native_instance_manager_with_optional_runtime(None)
}

#[cfg(feature = "management")]
pub fn native_cli_instance_manager(
    shared_runtime: bool,
    thread_count: u32,
) -> anyhow::Result<NativeInstanceManager> {
    let process_runtime = CoreProcessRuntime::new();
    let mut factory = NativeInstanceFactory::new(process_runtime).with_cli_event_logging();
    if shared_runtime {
        factory.shared_executor = Some(Arc::new(NativeInstanceExecutor::new(true, thread_count)?));
    }
    Ok(InstanceManager::new(factory, None))
}

pub fn create_native_instance(config: TomlConfig) -> anyhow::Result<Arc<NativeCoreInstance>> {
    NativeInstanceFactory::new(CoreProcessRuntime::new()).create(config, ())
}

/// Subscribes to native presentation events owned by this instance's runtime.
pub fn subscribe_native_instance_event(
    instance: &NativeCoreInstance,
) -> Option<EventBusSubscriber> {
    instance
        .runtime_host::<NativeInstanceRuntimeHost>()
        .map(NativeInstanceRuntimeHost::subscribe_event)
}

#[cfg(feature = "management-rpc")]
pub fn native_instance_manager_with_runtime(
    runtime_handle: tokio::runtime::Handle,
) -> NativeInstanceManager {
    native_instance_manager_with_optional_runtime(Some(runtime_handle))
}

#[cfg(feature = "management-rpc")]
pub fn native_compact_instance_manager_with_runtime(
    runtime_handle: tokio::runtime::Handle,
) -> NativeInstanceManager {
    let process_runtime = CoreProcessRuntime::new();
    let factory = NativeInstanceFactory::new(process_runtime)
        .with_runtime_handle(Some(runtime_handle.clone()))
        .with_compact_runtime();
    #[cfg(feature = "logging")]
    let factory = factory.with_cli_event_logging();
    InstanceManager::new(factory, Some(runtime_handle))
}

#[cfg(feature = "management")]
pub fn native_process_management(
    instances: Arc<NativeInstanceManager>,
    hooks: Arc<dyn easytier_core::management::InstanceMutationHooks>,
) -> NativeProcessManagement {
    NativeProcessManagement::new(
        instances,
        hooks,
        Arc::new(easytier_core::management::UnsupportedConfigFileStorage),
    )
}

#[cfg(feature = "management-rpc")]
fn native_instance_manager_with_optional_runtime(
    runtime_handle: Option<tokio::runtime::Handle>,
) -> NativeInstanceManager {
    let process_runtime = CoreProcessRuntime::new();
    InstanceManager::new(
        NativeInstanceFactory::new(process_runtime).with_runtime_handle(runtime_handle.clone()),
        runtime_handle,
    )
}

/// Native construction Adapter for the canonical core InstanceManager.
pub struct NativeInstanceFactory {
    process_runtime: Arc<CoreProcessRuntime>,
    #[cfg(feature = "tun")]
    shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
    runtime_handle: Option<tokio::runtime::Handle>,
    shared_executor: Option<Arc<NativeInstanceExecutor>>,
    compact_runtime: bool,
    external_transport: Option<NativeExternalTransport>,
    #[cfg(feature = "logging")]
    log_cli_events: bool,
}

impl NativeInstanceFactory {
    pub fn new(process_runtime: Arc<CoreProcessRuntime>) -> Self {
        Self {
            process_runtime,
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry: Arc::new(Mutex::new(SharedVirtualNicRegistry::new())),
            runtime_handle: None,
            shared_executor: None,
            compact_runtime: false,
            external_transport: None,
            #[cfg(feature = "logging")]
            log_cli_events: false,
        }
    }

    /// Plugs an external transport (for example iroh) into every instance
    /// this factory creates.
    pub fn with_external_transport(mut self, transport: NativeExternalTransport) -> Self {
        self.external_transport = Some(transport);
        self
    }

    #[cfg(feature = "logging")]
    fn with_cli_event_logging(mut self) -> Self {
        self.log_cli_events = true;
        self
    }

    #[cfg(feature = "management-rpc")]
    fn with_runtime_handle(mut self, runtime_handle: Option<tokio::runtime::Handle>) -> Self {
        self.runtime_handle = runtime_handle;
        self
    }

    #[cfg(feature = "management-rpc")]
    fn with_compact_runtime(mut self) -> Self {
        self.compact_runtime = true;
        self
    }
}

impl InstanceFactory for NativeInstanceFactory {
    type Instance = NativeCoreInstance;
    type CreateContext = ();
    type Error = anyhow::Error;

    fn create(
        &self,
        config: TomlConfig,
        (): Self::CreateContext,
    ) -> Result<Arc<Self::Instance>, Self::Error> {
        let executor = if self.compact_runtime {
            None
        } else if let Some(executor) = &self.shared_executor {
            Some(executor.clone())
        } else {
            let flags = config.get_flags();
            Some(Arc::new(NativeInstanceExecutor::new(
                flags.multi_thread,
                flags.multi_thread_count.max(2),
            )?))
        };
        let runtime_handle = executor
            .as_ref()
            .map(|executor| executor.handle())
            .or_else(|| self.runtime_handle.clone());
        let _runtime = runtime_handle.as_ref().map(tokio::runtime::Handle::enter);
        let instance = compose_native_core_instance(
            config,
            self.process_runtime.clone(),
            #[cfg(feature = "tun")]
            self.shared_virtual_nic_registry.clone(),
            self.compact_runtime,
            executor,
            self.external_transport.clone(),
        )?;
        #[cfg(feature = "logging")]
        if self.log_cli_events {
            let events = subscribe_native_instance_event(&instance)
                .ok_or_else(|| anyhow::anyhow!("native instance runtime host is unavailable"))?;
            super::cli_event_logger::spawn(instance.instance_id(), events);
        }
        Ok(instance)
    }
}

#[cfg(feature = "management-rpc")]
impl ProcessRuntimeProvider for NativeInstanceFactory {
    fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
        self.process_runtime.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::{future::pending, time::Duration};

    use easytier_core::instance::{CoreInstanceState, manager::ConfigFileControl};
    use tokio::runtime::RuntimeFlavor;

    use super::*;

    fn isolated_config(multi_thread: bool, count: u32) -> TomlConfig {
        let config = TomlConfig::default();
        let mut flags = config.get_flags();
        flags.no_tun = true;
        flags.enable_ipv6 = false;
        flags.disable_upnp = true;
        flags.disable_p2p = true;
        flags.disable_tcp_hole_punching = true;
        flags.disable_udp_hole_punching = true;
        flags.multi_thread = multi_thread;
        flags.multi_thread_count = count;
        config.set_flags(flags);
        config.set_listeners(Vec::new());
        config.set_stun_servers(Some(Vec::new()));
        config.set_stun_servers_v6(Some(Vec::new()));
        config.set_tcp_stun_servers(Some(Vec::new()));
        config
    }

    #[tokio::test]
    async fn manager_honors_per_instance_runtime_configuration_and_teardown() {
        let caller = tokio::runtime::Handle::current();
        let manager = native_instance_manager_with_runtime(caller.clone());
        let mut runtimes = Vec::new();
        let mut ids = Vec::new();
        for (multi_thread, count, workers) in
            [(false, 8, 1), (true, 4, 4), (true, 0, 2), (true, 1, 2)]
        {
            let config = isolated_config(multi_thread, count);
            let id = manager
                .run_network_instance(config, ConfigFileControl::STATIC_CONFIG)
                .unwrap();
            let runtime = manager.data_plane_runtime_handle(&id).unwrap();
            assert_ne!(runtime.id(), caller.id());
            assert_eq!(runtime.metrics().num_workers(), workers);
            assert_eq!(
                runtime.runtime_flavor(),
                if multi_thread {
                    RuntimeFlavor::MultiThread
                } else {
                    RuntimeFlavor::CurrentThread
                }
            );
            ids.push(id);
            runtimes.push(runtime);
        }
        assert_ne!(runtimes[0].id(), runtimes[1].id());
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager
                .instances()
                .iter()
                .any(|instance| !instance.is_ready())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("instances must start on their own executors");

        // Shared process resources must continue to work across distinct executors.
        let single = manager.instance(ids[0]).unwrap();
        let multi = manager.instance(ids[1]).unwrap();
        multi
            .add_connector(format!("ring://{}", ids[0]).parse().unwrap())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if single.connected_peers().await.contains(&multi.peer_id())
                    && multi.connected_peers().await.contains(&single.peer_id())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("single- and multi-thread instances must connect through the shared ring registry");
        drop(single);
        drop(multi);

        let instances = manager.instances();
        let tasks: Vec<_> = runtimes
            .iter()
            .map(|runtime| runtime.spawn(pending::<()>()))
            .collect();
        manager.delete_network_instances(ids.clone()).await.unwrap();
        assert!(
            instances
                .iter()
                .all(|instance| instance.state() == CoreInstanceState::Stopped)
        );
        assert!(
            ids.iter()
                .all(|id| manager.data_plane_runtime_handle(id).is_none())
        );
        drop(instances);
        for task in tasks {
            assert!(
                tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .expect("deleting the last instance owner must shut down its executor")
                    .unwrap_err()
                    .is_cancelled()
            );
        }
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn shared_runtime_survives_instance_deletion_and_stops_with_last_owner() {
        for workers in [1, 4] {
            let manager = native_cli_instance_manager(true, workers).unwrap();
            let first = manager.create(isolated_config(false, 8), ()).unwrap();
            let second = manager.create(isolated_config(true, 2), ()).unwrap();
            let runtime = first.runtime_handle().unwrap();
            assert_ne!(runtime.id(), tokio::runtime::Handle::current().id());
            assert_eq!(runtime.id(), second.runtime_handle().unwrap().id());
            assert_eq!(runtime.runtime_flavor(), RuntimeFlavor::MultiThread);
            assert_eq!(runtime.metrics().num_workers(), workers as usize);

            first.start().await.unwrap();
            second.start().await.unwrap();
            second
                .add_connector(format!("ring://{}", first.instance_id()).parse().unwrap())
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while !first.connected_peers().await.contains(&second.peer_id())
                    || !second.connected_peers().await.contains(&first.peer_id())
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("instances must connect on the shared runtime");

            manager
                .delete_network_instances([first.instance_id()])
                .await
                .unwrap();
            assert_eq!(first.state(), CoreInstanceState::Stopped);
            drop(first);
            assert_eq!(second.state(), CoreInstanceState::Running);
            tokio::time::timeout(
                Duration::from_secs(5),
                runtime.spawn(async {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }),
            )
            .await
            .unwrap()
            .unwrap();

            let added = manager.create(isolated_config(false, 16), ()).unwrap();
            assert_eq!(runtime.id(), added.runtime_handle().unwrap().id());
            added.start().await.unwrap();
            added
                .add_connector(format!("ring://{}", second.instance_id()).parse().unwrap())
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while !second.connected_peers().await.contains(&added.peer_id())
                    || !added.connected_peers().await.contains(&second.peer_id())
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("deleting one instance must leave the others functional");
            manager
                .delete_network_instances([added.instance_id(), second.instance_id()])
                .await
                .unwrap();
            drop(added);
            assert_eq!(second.state(), CoreInstanceState::Stopped);

            // A surviving instance owner keeps the executor alive after its manager.
            let task = runtime.spawn(pending::<()>());
            drop(manager);
            runtime.spawn(async {}).await.unwrap();
            assert!(!task.is_finished());
            drop(second);
            assert!(
                tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .expect("the last owner must shut down the shared executor")
                    .unwrap_err()
                    .is_cancelled()
            );
        }
    }

    #[test]
    fn direct_instance_outlives_its_callers_runtime() {
        for multi_thread in [false, true] {
            let caller = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            // Standard native construction no longer needs an entered caller runtime.
            let instance = create_native_instance(isolated_config(multi_thread, 3)).unwrap();
            caller.block_on(instance.start()).unwrap();
            drop(caller);
            let executor = instance.runtime_handle().unwrap();
            let caller = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            caller.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    executor.spawn(async {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }),
                )
                .await
                .unwrap()
                .unwrap();
                instance.stop().await;
            });
            assert_eq!(instance.state(), CoreInstanceState::Stopped);
            drop(instance);
        }
    }

    #[cfg(all(feature = "smoltcp", feature = "management"))]
    #[test]
    fn hot_added_port_forwards_outlive_the_callers_runtime() {
        use easytier_core::{
            config::{gateway::PortForwardConfig, runtime::CoreInstanceRuntimeConfig},
            instance::CoreInstanceConfig,
        };
        use easytier_proto::api::config::{
            ConfigPatchAction, InstanceConfigPatch, PortForwardPatch,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        for multi_thread in [false, true] {
            for via_patch in [false, true] {
                let observer = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let (tcp_echo, udp_echo) = observer.block_on(async {
                    (
                        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                        tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                    )
                });
                let tcp_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let udp_reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let forwards = vec![
                    PortForwardConfig {
                        bind_addr: tcp_reservation.local_addr().unwrap(),
                        dst_addr: tcp_echo.local_addr().unwrap(),
                        proto: "tcp".to_owned(),
                    },
                    PortForwardConfig {
                        bind_addr: udp_reservation.local_addr().unwrap(),
                        dst_addr: udp_echo.local_addr().unwrap(),
                        proto: "udp".to_owned(),
                    },
                ];
                let config = isolated_config(multi_thread, 2);
                // Local virtual-IP forwarding uses native loopback endpoints,
                // avoiding TUN devices, network namespaces and remote peers.
                config.set_ipv4(Some("127.0.0.1/32".parse().unwrap()));
                let instance = create_native_instance(config.clone()).unwrap();
                let caller = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                caller.block_on(async {
                    instance.start().await.unwrap();
                    drop(tcp_reservation);
                    drop(udp_reservation);
                    if via_patch {
                        easytier_core::management::apply_config_patch(
                            &instance,
                            InstanceConfigPatch {
                                port_forwards: forwards
                                    .iter()
                                    .cloned()
                                    .map(|forward| PortForwardPatch {
                                        action: ConfigPatchAction::Add as i32,
                                        cfg: Some(forward.into()),
                                    })
                                    .collect(),
                                ..Default::default()
                            },
                            None,
                        )
                        .await
                        .unwrap();
                    } else {
                        let mut normalized = CoreInstanceConfig::from_toml(&config).unwrap();
                        normalized.connectivity.runtime.gateway.port_forwards = forwards.clone();
                        instance
                            .update_runtime_config(CoreInstanceRuntimeConfig {
                                services: normalized.connectivity.runtime,
                                peer: Arc::new(normalized.peer.snapshot),
                            })
                            .await
                            .unwrap();
                    }
                });
                // No accept/receive task or reactor may depend on this runtime.
                drop(caller);
                assert_eq!(instance.state(), CoreInstanceState::Running);

                observer.block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), async {
                        let tcp_response = tokio::spawn(async move {
                            let (mut stream, _) = tcp_echo.accept().await.unwrap();
                            let mut request = [0; 4];
                            stream.read_exact(&mut request).await.unwrap();
                            stream.write_all(&request).await.unwrap();
                        });
                        let udp_response = tokio::spawn(async move {
                            let mut request = [0; 4];
                            let (len, source) = udp_echo.recv_from(&mut request).await.unwrap();
                            udp_echo.send_to(&request[..len], source).await.unwrap();
                        });
                        let mut stream = tokio::net::TcpStream::connect(forwards[0].bind_addr)
                            .await
                            .unwrap();
                        stream.write_all(b"ping").await.unwrap();
                        let mut reply = [0; 4];
                        stream.read_exact(&mut reply).await.unwrap();
                        assert_eq!(&reply, b"ping");
                        tcp_response.await.unwrap();

                        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        socket
                            .send_to(b"pong", forwards[1].bind_addr)
                            .await
                            .unwrap();
                        let (len, _) = socket.recv_from(&mut reply).await.unwrap();
                        assert_eq!(&reply[..len], b"pong");
                        udp_response.await.unwrap();
                    })
                    .await
                    .expect("hot-added TCP/UDP forwarding must survive caller-runtime shutdown");
                    instance.stop().await;
                });
                assert_eq!(instance.state(), CoreInstanceState::Stopped);
            }
        }
    }

    #[tokio::test]
    async fn compact_manager_retains_the_supplied_runtime() {
        let caller = tokio::runtime::Handle::current();
        let manager = native_compact_instance_manager_with_runtime(caller.clone());
        let instance = manager.create(isolated_config(true, 8), ()).unwrap();
        assert!(instance.runtime_handle().is_none());
        assert_eq!(
            manager
                .data_plane_runtime_handle(&instance.instance_id())
                .unwrap()
                .id(),
            caller.id()
        );
        instance.start().await.unwrap();
        manager
            .delete_network_instances([instance.instance_id()])
            .await
            .unwrap();
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
    }

    #[tokio::test]
    async fn core_manager_stores_and_runs_native_core_instance_directly() {
        let factory = NativeInstanceFactory::new(CoreProcessRuntime::new());
        let manager = InstanceManager::new(factory, None);
        let config = TomlConfig::default();
        let mut flags = config.get_flags();
        flags.no_tun = true;
        config.set_flags(flags);
        config.set_listeners(Vec::new());

        let instance = manager.create(config, ()).unwrap();
        instance.start().await.unwrap();
        assert_eq!(instance.state(), CoreInstanceState::Running);

        manager
            .delete_network_instances([instance.instance_id()])
            .await
            .unwrap();
        assert_eq!(instance.state(), CoreInstanceState::Stopped);
    }

    #[test]
    fn configured_runtime_supports_synchronous_instance_construction() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let factory = NativeInstanceFactory::new(CoreProcessRuntime::new())
            .with_runtime_handle(Some(runtime.handle().clone()));
        let manager = InstanceManager::new(factory, Some(runtime.handle().clone()));
        let config = TomlConfig::default();
        config.set_listeners(Vec::new());

        let instance = manager.create(config, ()).unwrap();

        drop(instance);
    }

    #[test]
    fn event_subscription_is_recovered_from_the_native_runtime() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let factory = NativeInstanceFactory::new(CoreProcessRuntime::new())
            .with_runtime_handle(Some(runtime.handle().clone()));
        let manager = InstanceManager::new(factory, Some(runtime.handle().clone()));
        let config = TomlConfig::default();
        config.set_listeners(Vec::new());

        let instance = manager.create(config, ()).unwrap();
        assert!(subscribe_native_instance_event(&instance).is_some());
    }
}
