use async_trait::async_trait;
use uuid::Uuid;

use easytier_proto::{
    api::config::{
        ConfigRpc, InstanceConfigPatch, PatchConfigRequest, VpnPortalClientPatch,
        WireGuardClientPatch,
    },
    api::instance::{InstanceIdentifier, instance_identifier},
    api::manage::{
        CollectNetworkInfoRequest, CollectNetworkInfoResponse, DeleteNetworkInstanceRequest,
        GetNetworkInstanceConfigRequest, ListNetworkInstanceMetaRequest,
        ListNetworkInstanceRequest, NetworkConfig, NetworkMeta, RunNetworkInstanceRequest,
        ValidateConfigRequest, ValidateConfigResponse, WebClientService,
    },
    rpc_types::controller::BaseController,
};

use crate::config::{api_input::NetworkConfigExt as _, toml::ConfigSource};

use super::{config_source_from_rpc, config_source_to_rpc};

#[async_trait]
pub trait RemoteClientManager<T, C, E>
where
    T: Clone + Send + 'static,
    C: PersistentConfig<E> + Send + 'static,
    E: Send + 'static,
{
    fn get_rpc_client(
        &self,
        identify: T,
    ) -> Option<Box<dyn WebClientService<Controller = BaseController> + Send>>;

    fn get_storage(&self) -> &impl Storage<T, C, E>;

    fn get_config_rpc_client(
        &self,
        identify: T,
    ) -> Option<Box<dyn ConfigRpc<Controller = BaseController> + Send>>;

    async fn handle_patch_vpn_portal_clients(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        patches: Vec<VpnPortalClientPatch>,
    ) -> Result<(), RemoteClientError<E>> {
        // The caller serializes this operation with its other device changes
        // and (for Web) desired-config updates and runtime reconciliation.
        if patches.is_empty() {
            return Ok(());
        }
        let stored = self
            .get_storage()
            .get_network_config(identify.clone(), &inst_id.to_string())
            .await
            .map_err(RemoteClientError::PersistentError)?;
        let mut desired = None;
        if let Some(stored) = stored {
            let mut config = stored
                .get_network_config()
                .map_err(RemoteClientError::PersistentError)?;
            let candidate = config
                .gen_config()
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            super::config_patch::apply_vpn_portal_client_patches(&candidate, patches.clone())
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            let normalized = crate::instance::CoreInstanceConfig::from_toml(&candidate)
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            // Pending saved clients, addresses and ACL declarations may differ
            // from runtime. Validate the actual saved candidate as well.
            crate::gateway::vpn_portal::validate_clients(
                normalized.vpn_portal.as_ref().unwrap(),
                &super::config_patch::runtime_config_from_normalized(&normalized),
            )
            .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            let updated = NetworkConfig::new_from_config(&candidate)
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            // Keep pending saved changes, including the listener and key.
            // Only the requested device changes belong to this operation.
            config.vpn_portal_config.as_mut().unwrap().clients =
                updated.vpn_portal_config.unwrap().clients;
            desired = Some((config, stored.get_network_config_source()));
        }
        let client = self
            .get_config_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        client
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: Some(InstanceIdentifier {
                        selector: Some(instance_identifier::Selector::Id(inst_id.into())),
                    }),
                    patch: Some(InstanceConfigPatch {
                        vpn_portal_clients: patches,
                        ..Default::default()
                    }),
                },
            )
            .await?;

        // PatchConfig persists the node's TOML file, when present. GUI and
        // Web also own saved configurations that must retain this change.
        let (config, source) = if let Some(desired) = desired {
            desired
        } else {
            let rpc = self
                .get_rpc_client(identify.clone())
                .ok_or(RemoteClientError::ClientNotFound)?;
            let response = rpc
                .get_network_instance_config(
                    BaseController::default(),
                    GetNetworkInstanceConfigRequest {
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await?;
            let config = response.config.ok_or_else(|| {
                RemoteClientError::NotFound(format!("No running network instance: {inst_id}"))
            })?;
            let source = config_source_from_rpc(response.source).unwrap_or(ConfigSource::User);
            (config, source)
        };
        self.get_storage()
            .insert_or_update_user_network_config(identify, inst_id, config, source)
            .await
            .map_err(RemoteClientError::PersistentError)
    }

    async fn handle_patch_wireguard_client(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        patch: WireGuardClientPatch,
    ) -> Result<(), RemoteClientError<E>> {
        let stored = self
            .get_storage()
            .get_network_config(identify.clone(), &inst_id.to_string())
            .await
            .map_err(RemoteClientError::PersistentError)?;
        let mut desired = None;
        if let Some(stored) = stored {
            let mut config = stored
                .get_network_config()
                .map_err(RemoteClientError::PersistentError)?;
            let candidate = config
                .gen_config()
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            super::config_patch::apply_wireguard_client_patch(&candidate, patch.clone())
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            let _ = crate::instance::CoreInstanceConfig::from_toml(&candidate)
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            let updated = NetworkConfig::new_from_config(&candidate)
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            config.vpn_portal_config = updated.vpn_portal_config;
            desired = Some((config, stored.get_network_config_source()));
        }
        let client = self
            .get_config_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        client
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: Some(InstanceIdentifier {
                        selector: Some(instance_identifier::Selector::Id(inst_id.into())),
                    }),
                    patch: Some(InstanceConfigPatch {
                        wireguard_client: Some(patch),
                        ..Default::default()
                    }),
                },
            )
            .await?;

        let (config, source) = if let Some(desired) = desired {
            desired
        } else {
            let rpc = self
                .get_rpc_client(identify.clone())
                .ok_or(RemoteClientError::ClientNotFound)?;
            let response = rpc
                .get_network_instance_config(
                    BaseController::default(),
                    GetNetworkInstanceConfigRequest {
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await?;
            let config = response.config.ok_or_else(|| {
                RemoteClientError::NotFound(format!("No running network instance: {inst_id}"))
            })?;
            let source = config_source_from_rpc(response.source).unwrap_or(ConfigSource::User);
            (config, source)
        };
        self.get_storage()
            .insert_or_update_user_network_config(identify, inst_id, config, source)
            .await
            .map_err(RemoteClientError::PersistentError)
    }

    async fn handle_validate_config(
        &self,
        identify: T,
        config: NetworkConfig,
    ) -> Result<ValidateConfigResponse, RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify)
            .ok_or(RemoteClientError::ClientNotFound)?;
        client
            .validate_config(
                BaseController::default(),
                ValidateConfigRequest {
                    config: Some(config),
                },
            )
            .await
            .map_err(RemoteClientError::RpcError)
    }

    async fn handle_run_network_instance(
        &self,
        identify: T,
        config: NetworkConfig,
        save: bool,
    ) -> Result<(), RemoteClientError<E>> {
        self.handle_run_network_instance_with_source(identify, config, save, ConfigSource::User)
            .await
    }

    async fn handle_run_network_instance_with_source(
        &self,
        identify: T,
        config: NetworkConfig,
        save: bool,
        source: ConfigSource,
    ) -> Result<(), RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        let resp = client
            .run_network_instance(
                BaseController::default(),
                RunNetworkInstanceRequest {
                    inst_id: None,
                    config: Some(config.clone()),
                    overwrite: true,
                    source: config_source_to_rpc(source),
                },
            )
            .await?;

        if save {
            self.get_storage()
                .insert_or_update_user_network_config(
                    identify,
                    resp.inst_id.unwrap_or_default().into(),
                    config,
                    source,
                )
                .await
                .map_err(RemoteClientError::PersistentError)?;
        }

        Ok(())
    }

    async fn handle_collect_network_info(
        &self,
        identify: T,
        inst_ids: Option<Vec<uuid::Uuid>>,
    ) -> Result<CollectNetworkInfoResponse, RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify)
            .ok_or(RemoteClientError::ClientNotFound)?;
        let resp = client
            .collect_network_info(
                BaseController::default(),
                CollectNetworkInfoRequest {
                    inst_ids: inst_ids
                        .unwrap_or_default()
                        .into_iter()
                        .map(|id| id.into())
                        .collect(),
                },
            )
            .await?;

        Ok(resp)
    }

    async fn handle_list_network_instance_ids(
        &self,
        identify: T,
    ) -> Result<ListNetworkInstanceIdsJsonResp, RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        let ret = client
            .list_network_instance(BaseController::default(), ListNetworkInstanceRequest {})
            .await?;

        let running_inst_ids = ret.inst_ids.clone().into_iter().collect();

        // collect networks that are disabled
        let disabled_inst_ids = self
            .get_storage()
            .list_network_configs(identify, ListNetworkProps::All)
            .await
            .map_err(RemoteClientError::PersistentError)?
            .iter()
            .map(|x| {
                Into::<easytier_proto::common::Uuid>::into(x.get_network_inst_id().to_string())
            })
            .filter(|id| !ret.inst_ids.contains(id))
            .collect::<Vec<_>>();

        Ok(ListNetworkInstanceIdsJsonResp {
            running_inst_ids,
            disabled_inst_ids,
        })
    }

    async fn handle_remove_network_instances(
        &self,
        identify: T,
        inst_ids: Vec<uuid::Uuid>,
    ) -> Result<(), RemoteClientError<E>> {
        if inst_ids.is_empty() {
            return Ok(());
        }
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        self.get_storage()
            .delete_network_configs(identify, &inst_ids)
            .await
            .map_err(RemoteClientError::PersistentError)?;

        client
            .delete_network_instance(
                BaseController::default(),
                DeleteNetworkInstanceRequest {
                    inst_ids: inst_ids.into_iter().map(|id| id.into()).collect(),
                },
            )
            .await?;

        Ok(())
    }

    async fn handle_update_network_state(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        disabled: bool,
    ) -> Result<(), RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;

        let (cfg, source) = self
            .handle_get_network_config_with_source(identify.clone(), inst_id)
            .await?;

        if disabled {
            self.get_storage()
                .insert_or_update_user_network_config(
                    identify.clone(),
                    inst_id,
                    cfg.clone(),
                    source,
                )
                .await
                .map_err(RemoteClientError::PersistentError)?;

            client
                .delete_network_instance(
                    BaseController::default(),
                    DeleteNetworkInstanceRequest {
                        inst_ids: vec![inst_id.into()],
                    },
                )
                .await?;
        } else {
            client
                .run_network_instance(
                    BaseController::default(),
                    RunNetworkInstanceRequest {
                        inst_id: Some(inst_id.into()),
                        config: Some(cfg),
                        overwrite: true,
                        source: config_source_to_rpc(source),
                    },
                )
                .await?;
        }

        self.get_storage()
            .update_network_config_state(identify, inst_id, disabled)
            .await
            .map_err(RemoteClientError::PersistentError)?;

        Ok(())
    }

    async fn handle_get_network_metas(
        &self,
        identify: T,
        inst_ids: Vec<uuid::Uuid>,
    ) -> Result<GetNetworkMetasResponse, RemoteClientError<E>> {
        let mut metas = std::collections::HashMap::new();

        if let Some(client) = self.get_rpc_client(identify.clone())
            && let Ok(resp) = client
                .list_network_instance_meta(
                    BaseController::default(),
                    ListNetworkInstanceMetaRequest {
                        inst_ids: inst_ids.iter().cloned().map(|id| id.into()).collect(),
                    },
                )
                .await
        {
            for meta in resp.metas {
                if let Some(inst_id) = meta.inst_id.as_ref() {
                    let inst_id: uuid::Uuid = (*inst_id).into();
                    metas.insert(inst_id, meta);
                }
            }
        }

        for instance_id in inst_ids {
            if metas.contains_key(&instance_id) {
                continue;
            }
            let (config, source) = self
                .handle_get_network_config_with_source(identify.clone(), instance_id)
                .await?;
            let network_name = config.network_name.unwrap_or_default();
            metas.insert(
                instance_id,
                NetworkMeta {
                    inst_id: Some(instance_id.into()),
                    network_name: network_name.clone(),
                    config_permission: 0,
                    instance_name: network_name,
                    source: config_source_to_rpc(source),
                },
            );
        }

        Ok(GetNetworkMetasResponse { metas })
    }

    async fn handle_save_network_config(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        config: NetworkConfig,
    ) -> Result<(), RemoteClientError<E>> {
        self.handle_save_network_config_with_source(identify, inst_id, config, ConfigSource::User)
            .await
    }

    async fn handle_save_network_config_with_source(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        config: NetworkConfig,
        source: ConfigSource,
    ) -> Result<(), RemoteClientError<E>> {
        self.get_storage()
            .insert_or_update_user_network_config(identify.clone(), inst_id, config, source)
            .await
            .map_err(RemoteClientError::PersistentError)?;
        self.get_storage()
            .update_network_config_state(identify, inst_id, true)
            .await
            .map_err(RemoteClientError::PersistentError)?;
        Ok(())
    }

    async fn handle_get_network_config(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
    ) -> Result<NetworkConfig, RemoteClientError<E>> {
        self.handle_get_network_config_with_source(identify, inst_id)
            .await
            .map(|(config, _)| config)
    }

    async fn handle_get_network_config_with_source(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
    ) -> Result<(NetworkConfig, ConfigSource), RemoteClientError<E>> {
        if let Some(client) = self.get_rpc_client(identify.clone())
            && let Ok(resp) = client
                .get_network_instance_config(
                    BaseController::default(),
                    GetNetworkInstanceConfigRequest {
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await
            && let Some(config) = resp.config
        {
            let source = if let Some(source) = config_source_from_rpc(resp.source) {
                source
            } else {
                self.get_storage()
                    .get_network_config(identify.clone(), &inst_id.to_string())
                    .await
                    .map_err(RemoteClientError::PersistentError)?
                    .map(|cfg| cfg.get_runtime_network_config_source())
                    .unwrap_or(ConfigSource::User)
            };
            return Ok((config, source));
        }

        let inst_id = inst_id.to_string();

        let db_row = self
            .get_storage()
            .get_network_config(identify, &inst_id)
            .await
            .map_err(RemoteClientError::PersistentError)?
            .ok_or(RemoteClientError::NotFound(format!(
                "No such network instance: {}",
                inst_id
            )))?;

        Ok((
            db_row
                .get_network_config()
                .map_err(RemoteClientError::PersistentError)?,
            db_row.get_runtime_network_config_source(),
        ))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RemoteClientError<E> {
    #[error("Client not found")]
    ClientNotFound,
    #[error("Not found: {0}")]
    NotFound(String),
    #[error(transparent)]
    RpcError(#[from] easytier_proto::rpc_types::error::Error),
    #[error(transparent)]
    PersistentError(E),
    #[error("Other error: {0}")]
    Other(String),
}

pub enum ListNetworkProps {
    All,
    EnabledOnly,
    DisabledOnly,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct ListNetworkInstanceIdsJsonResp {
    running_inst_ids: Vec<easytier_proto::common::Uuid>,
    disabled_inst_ids: Vec<easytier_proto::common::Uuid>,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct GetNetworkMetasResponse {
    metas: std::collections::HashMap<uuid::Uuid, NetworkMeta>,
}

pub trait PersistentConfig<E> {
    fn get_network_inst_id(&self) -> &str;
    fn get_network_config(&self) -> Result<NetworkConfig, E>;
    fn get_network_config_source(&self) -> ConfigSource;
    fn get_runtime_network_config_source(&self) -> ConfigSource {
        self.get_network_config_source()
    }
}

#[async_trait]
pub trait Storage<T, C, E>: Send + Sync
where
    C: PersistentConfig<E>,
{
    async fn insert_or_update_user_network_config(
        &self,
        identify: T,
        network_inst_id: Uuid,
        network_config: NetworkConfig,
        source: ConfigSource,
    ) -> Result<(), E>;

    async fn delete_network_configs(&self, identify: T, network_inst_ids: &[Uuid])
    -> Result<(), E>;

    async fn update_network_config_state(
        &self,
        identify: T,
        network_inst_id: Uuid,
        disabled: bool,
    ) -> Result<(), E>;

    async fn list_network_configs(&self, identify: T, props: ListNetworkProps)
    -> Result<Vec<C>, E>;

    async fn get_network_config(&self, identify: T, network_inst_id: &str) -> Result<Option<C>, E>;
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use easytier_proto::api::{
        config::{ConfigPatchAction, GetConfigRequest, GetConfigResponse, PatchConfigResponse},
        manage::{NetworkingMethod, VpnPortalClientConfig, VpnPortalConfig},
    };

    use super::*;

    #[derive(Clone)]
    struct SavedConfig(NetworkConfig, ConfigSource);

    impl PersistentConfig<anyhow::Error> for SavedConfig {
        fn get_network_inst_id(&self) -> &str {
            self.0.instance_id.as_deref().unwrap()
        }

        fn get_network_config(&self) -> anyhow::Result<NetworkConfig> {
            Ok(self.0.clone())
        }

        fn get_network_config_source(&self) -> ConfigSource {
            self.1
        }
    }

    #[async_trait]
    impl Storage<(), SavedConfig, anyhow::Error> for Mutex<Option<SavedConfig>> {
        async fn insert_or_update_user_network_config(
            &self,
            _: (),
            _: Uuid,
            config: NetworkConfig,
            source: ConfigSource,
        ) -> anyhow::Result<()> {
            *self.lock().unwrap() = Some(SavedConfig(config, source));
            Ok(())
        }

        async fn get_network_config(&self, _: (), _: &str) -> anyhow::Result<Option<SavedConfig>> {
            Ok(self.lock().unwrap().clone())
        }

        async fn delete_network_configs(&self, _: (), _: &[Uuid]) -> anyhow::Result<()> {
            unreachable!()
        }

        async fn update_network_config_state(&self, _: (), _: Uuid, _: bool) -> anyhow::Result<()> {
            unreachable!()
        }

        async fn list_network_configs(
            &self,
            _: (),
            _: ListNetworkProps,
        ) -> anyhow::Result<Vec<SavedConfig>> {
            unreachable!()
        }
    }

    struct PatchRpc {
        fail: bool,
    }

    #[async_trait]
    impl ConfigRpc for PatchRpc {
        type Controller = BaseController;

        async fn patch_config(
            &self,
            _: BaseController,
            _: PatchConfigRequest,
        ) -> easytier_proto::rpc_types::error::Result<PatchConfigResponse> {
            if self.fail {
                Err(easytier_proto::rpc_types::error::Error::Shutdown)
            } else {
                Ok(PatchConfigResponse::default())
            }
        }

        async fn get_config(
            &self,
            _: BaseController,
            _: GetConfigRequest,
        ) -> easytier_proto::rpc_types::error::Result<GetConfigResponse> {
            unreachable!()
        }
    }

    struct ClientManager {
        storage: Mutex<Option<SavedConfig>>,
        patch_fails: bool,
    }

    #[async_trait]
    impl RemoteClientManager<(), SavedConfig, anyhow::Error> for ClientManager {
        fn get_rpc_client(
            &self,
            _: (),
        ) -> Option<Box<dyn WebClientService<Controller = BaseController> + Send>> {
            // The session is unavailable for any read after PatchConfig.
            None
        }

        fn get_storage(&self) -> &impl Storage<(), SavedConfig, anyhow::Error> {
            &self.storage
        }

        fn get_config_rpc_client(
            &self,
            _: (),
        ) -> Option<Box<dyn ConfigRpc<Controller = BaseController> + Send>> {
            Some(Box::new(PatchRpc {
                fail: self.patch_fails,
            }))
        }
    }

    fn saved_config() -> NetworkConfig {
        NetworkConfig {
            instance_id: Some(Uuid::new_v4().to_string()),
            hostname: Some("pending-hostname".to_owned()),
            network_secret: Some("network-secret".to_owned()),
            networking_method: Some(NetworkingMethod::Standalone as i32),
            vpn_portal_config: Some(VpnPortalConfig {
                wireguard_listen: "0.0.0.0:51821".to_owned(),
                wireguard_private_key: Some(
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=".to_owned(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn add_client() -> VpnPortalClientPatch {
        VpnPortalClientPatch {
            action: ConfigPatchAction::Add as i32,
            client: Some(VpnPortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.0.0.2/24".to_owned(),
                groups: Vec::new(),
            }),
        }
    }

    #[tokio::test]
    async fn portal_patch_persists_saved_config_without_a_followup_rpc() {
        for source in [ConfigSource::Web, ConfigSource::User] {
            let mut expected = saved_config();
            let manager = ClientManager {
                storage: Mutex::new(Some(SavedConfig(expected.clone(), source))),
                patch_fails: false,
            };
            manager
                .handle_patch_vpn_portal_clients(
                    (),
                    expected.instance_id.as_ref().unwrap().parse().unwrap(),
                    vec![add_client()],
                )
                .await
                .unwrap();

            expected.vpn_portal_config.as_mut().unwrap().clients =
                vec![add_client().client.unwrap()];
            let saved = manager.storage.lock().unwrap();
            let saved = saved.as_ref().unwrap();
            assert_eq!(saved.0, expected);
            assert_eq!(saved.1, source);
        }
    }

    #[tokio::test]
    async fn portal_patch_failure_preserves_saved_config() {
        for source in [ConfigSource::Web, ConfigSource::User] {
            let config = saved_config();
            let manager = ClientManager {
                storage: Mutex::new(Some(SavedConfig(config.clone(), source))),
                patch_fails: true,
            };
            let result = manager
                .handle_patch_vpn_portal_clients(
                    (),
                    config.instance_id.as_ref().unwrap().parse().unwrap(),
                    vec![add_client()],
                )
                .await;

            assert!(matches!(result, Err(RemoteClientError::RpcError(_))));
            let saved = manager.storage.lock().unwrap();
            let saved = saved.as_ref().unwrap();
            assert_eq!(saved.0, config);
            assert_eq!(saved.1, source);
        }
    }

    #[tokio::test]
    async fn portal_patch_without_saved_config_requires_runtime_config() {
        let manager = ClientManager {
            storage: Mutex::new(None),
            patch_fails: false,
        };
        let result = manager
            .handle_patch_vpn_portal_clients((), Uuid::new_v4(), vec![add_client()])
            .await;

        assert!(matches!(result, Err(RemoteClientError::ClientNotFound)));
        assert!(manager.storage.lock().unwrap().is_none());
    }
}
