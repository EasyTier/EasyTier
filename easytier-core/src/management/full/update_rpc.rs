use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use easytier_proto::{
    api::update::{
        GetUpdateStatusRequest, GetUpdateStatusResponse, StartUpdateRequest, StartUpdateResponse,
        UpdateRpc,
    },
    rpc_types::{self, controller::BaseController},
    web::{GetUpdateChunkRequest, RemoteUpdateSupport, WebServerService},
};

/// Replaces the running program on behalf of the config server.
pub trait UpdateControl: Send + Sync + 'static {
    /// Reported in every heartbeat, so this must be cheap.
    fn support(&self) -> RemoteUpdateSupport;

    /// Starts an update in the background, or explains why it cannot start.
    fn start(
        &self,
        request: StartUpdateRequest,
        package: Arc<dyn UpdatePackageReader>,
    ) -> anyhow::Result<()>;

    fn status(&self) -> GetUpdateStatusResponse;
}

/// Reads the update package that the config server offers to this machine.
#[async_trait]
pub trait UpdatePackageReader: Send + Sync + 'static {
    async fn read_chunk(
        &self,
        update_id: &str,
        offset: u64,
        length: u32,
        timeout: Duration,
    ) -> anyhow::Result<Vec<u8>>;
}

type ConfigServerClient = Arc<dyn WebServerService<Controller = BaseController> + Send + Sync>;

/// The newest config-server session, so that a transfer survives a reconnect.
#[derive(Default)]
pub(super) struct CurrentConfigServer(Mutex<Option<ConfigServerClient>>);

impl CurrentConfigServer {
    pub(super) fn set(&self, client: ConfigServerClient) {
        *self.0.lock().unwrap() = Some(client);
    }
}

#[async_trait]
impl UpdatePackageReader for CurrentConfigServer {
    async fn read_chunk(
        &self,
        update_id: &str,
        offset: u64,
        length: u32,
        timeout: Duration,
    ) -> anyhow::Result<Vec<u8>> {
        let client = self
            .0
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not connected to the config server"))?;
        let controller = BaseController {
            timeout_ms: timeout.as_millis().try_into().unwrap_or(i32::MAX),
            ..Default::default()
        };
        let response = client
            .get_update_chunk(
                controller,
                GetUpdateChunkRequest {
                    update_id: update_id.to_owned(),
                    offset,
                    length,
                },
            )
            .await?;
        Ok(response.data)
    }
}

/// Unlike the other management services, this one is registered only on
/// config-server sessions. The local RPC portal does not authenticate callers.
#[derive(Clone)]
pub(super) struct UpdateManagementRpc {
    control: Arc<dyn UpdateControl>,
    package: Arc<dyn UpdatePackageReader>,
}

impl UpdateManagementRpc {
    pub(super) fn new(
        control: Arc<dyn UpdateControl>,
        package: Arc<dyn UpdatePackageReader>,
    ) -> Self {
        Self { control, package }
    }
}

#[async_trait]
impl UpdateRpc for UpdateManagementRpc {
    type Controller = BaseController;

    async fn start_update(
        &self,
        _: BaseController,
        request: StartUpdateRequest,
    ) -> rpc_types::error::Result<StartUpdateResponse> {
        self.control.start(request, self.package.clone())?;
        Ok(StartUpdateResponse {})
    }

    async fn get_update_status(
        &self,
        _: BaseController,
        _: GetUpdateStatusRequest,
    ) -> rpc_types::error::Result<GetUpdateStatusResponse> {
        Ok(self.control.status())
    }
}
