#[cfg(feature = "management")]
pub mod application_client;
#[cfg(feature = "management")]
mod application_rpc;
#[cfg(feature = "management")]
pub mod application_snapshot;
#[cfg(feature = "management")]
mod compiled;
mod config_patch;
mod instance_info;
#[cfg(feature = "management")]
mod logger_rpc;
#[cfg(feature = "management")]
pub(super) mod packet_proxy;
mod process_rpc;
#[cfg(feature = "management")]
pub mod remote_client;
#[cfg(feature = "management")]
mod update_rpc;
mod web_client;

use std::sync::Arc;

#[cfg(any(not(feature = "management"), test))]
use easytier_proto::api::config::ConfigRpcServer;
use easytier_proto::api::manage::WebClientServiceServer;
#[cfg(feature = "management")]
use easytier_proto::{
    api::logger::{LoggerRpc, LoggerRpcServer},
    rpc_types::controller::BaseController,
};

use crate::{
    config::toml::ConfigSource,
    instance::{
        CoreInstance, CoreInstanceHost,
        manager::{InstanceFactory, InstanceManager},
    },
    rpc::service_registry::ServiceRegistry,
};

use super::{
    ConfigFileControl, ConfigFilePermission, DaemonGuard, resolve_optional_instance_by_name,
};

#[cfg(feature = "management")]
pub use compiled::register_instance_management_rpc;
pub use config_patch::{ConfigPatchPersistence, apply_config_patch};
pub use instance_info::network_instance_running_info;
#[cfg(feature = "management")]
pub use logger_rpc::{
    LoggerControl, LoggerManagementRpc, UnsupportedLoggerControl, log_level_name, parse_log_level,
};
pub use process_rpc::{
    ConfigFileStorage, InstanceMutationHooks, InstanceMutationResult, ProcessManagement,
    ProcessManagementRpc, UnsupportedConfigFileStorage,
};
#[cfg(feature = "management")]
pub use update_rpc::{UpdateControl, UpdatePackageReader};
#[cfg(target_os = "wasi")]
pub(crate) use web_client::WebClientBackend;
pub use web_client::{ConfigServerEndpoint, WebClient, WebClientConfig};

#[cfg(feature = "management")]
pub use super::instance_rpc::full::call_instance_json_rpc;

pub fn config_source_from_rpc(source: i32) -> Option<ConfigSource> {
    match easytier_proto::api::manage::ConfigSource::try_from(source).ok() {
        Some(easytier_proto::api::manage::ConfigSource::Web) => Some(ConfigSource::Web),
        Some(easytier_proto::api::manage::ConfigSource::User) => Some(ConfigSource::User),
        _ => None,
    }
}

pub fn config_source_to_rpc(source: ConfigSource) -> i32 {
    match source {
        ConfigSource::User => easytier_proto::api::manage::ConfigSource::User as i32,
        ConfigSource::Web => easytier_proto::api::manage::ConfigSource::Web as i32,
    }
}

/// Registers the complete process-level management surface once.
#[cfg(feature = "management")]
pub fn register_management_rpc<F, H>(
    instances: Arc<InstanceManager<F>>,
    registry: &ServiceRegistry,
    hooks: Arc<dyn InstanceMutationHooks>,
    storage: Arc<dyn ConfigFileStorage>,
    logger: Arc<dyn LoggerControl>,
) where
    F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()>,
    F::Error: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static,
    H: CoreInstanceHost,
{
    register_instance_management_rpc(instances.clone(), registry, storage.clone());
    registry.register(LoggerRpcServer::new(LoggerManagementRpc::new(logger)), "");
    registry.register(
        WebClientServiceServer::new(ProcessManagementRpc::<F>::new(instances, hooks, storage)),
        "",
    );
}

/// Registers the compact reverse-RPC surface required by easytier-web.
#[cfg(any(not(feature = "management"), test))]
pub(crate) fn register_web_client_rpc<F, H>(
    instances: Arc<InstanceManager<F>>,
    registry: &ServiceRegistry,
    hooks: Arc<dyn InstanceMutationHooks>,
    storage: Arc<dyn ConfigFileStorage>,
) where
    F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()>,
    F::Error: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static,
    H: CoreInstanceHost,
{
    let config_rpc = super::instance_rpc::InstanceManagementRpc::<F>::new_with_config_storage(
        instances.clone(),
        storage.clone(),
    );
    registry.register(ConfigRpcServer::new(config_rpc), "");
    registry.register(
        WebClientServiceServer::new(ProcessManagementRpc::<F>::new(instances, hooks, storage)),
        "",
    );
}

#[cfg(feature = "management")]
pub async fn call_management_json_rpc<F, H>(
    manager: &Arc<InstanceManager<F>>,
    logger: Arc<dyn LoggerControl>,
    service_name: &str,
    method_name: &str,
    domain_name: Option<&str>,
    payload: serde_json::Value,
) -> crate::proto::rpc_types::error::Result<serde_json::Value>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    if service_name == "api.manage.WebClientService" {
        return Err(anyhow::anyhow!(
            "service {service_name} is not exposed through FFI/JNI generic RPC"
        )
        .into());
    }
    if service_name == "api.logger.LoggerRpcService" {
        return LoggerRpc::json_call_method(
            &LoggerManagementRpc::new(logger),
            BaseController::default(),
            method_name,
            payload,
        )
        .await;
    }
    call_instance_json_rpc(manager, service_name, method_name, domain_name, payload).await
}
