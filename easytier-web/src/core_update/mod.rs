//! Updates connected cores to an official release.
//!
//! A device either downloads the release itself, or pulls it through its session
//! from this server. The device makes the final decision in both cases.

mod release;
#[cfg(test)]
mod tests;

use std::{
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail, ensure};
use dashmap::DashMap;
use easytier::{
    proto::{
        api::update::{
            GetUpdateStatusRequest, GetUpdateStatusResponse, PackageSource, StartUpdateRequest,
            UpdateRpc, UpdateRpcClientFactory, UpdateState,
        },
        rpc_types::{self, controller::BaseController},
        web::{HeartbeatRequest, RemoteUpdateSupport, remote_update_support::Blocker},
    },
    remote_update::ReleaseVersion,
};

use crate::{
    client_manager::{ClientManager, session::Session},
    db::UserIdInDb,
};

pub use release::Releases;
use release::{Package, PackageData};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long a device may stay away before its update counts as failed.
const OFFLINE_TIMEOUT: Duration = Duration::from_secs(180);
const START_ATTEMPTS: usize = 3;
const MAX_CHUNK_SIZE: u32 = 64 * 1024;

type DeviceKey = (UserIdInDb, uuid::Uuid);

/// Who downloads the release from GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// The device downloads the release itself.
    Download,
    /// This server downloads the release and delivers it to the device.
    Deliver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    /// This server looks up the release and, to deliver it, downloads it.
    Preparing,
    /// The device receives the package.
    Downloading,
    Installing,
    Restarting,
    Succeeded,
    Failed,
}

impl UpdateStage {
    fn is_finished(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UpdateProgress {
    pub version: String,
    pub mode: UpdateMode,
    pub stage: UpdateStage,
    pub received_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("device is not connected")]
    NotConnected,
    #[error("an update of this device is already in progress")]
    InProgress,
    #[error("{0}")]
    Refused(String),
}

/// The last update of one device.
struct Update {
    id: String,
    version: ReleaseVersion,
    progress: Mutex<UpdateProgress>,
    /// Set while the device may pull the package from this server.
    package: Mutex<Option<PackageData>>,
}

impl Update {
    fn new(version: ReleaseVersion, mode: UpdateMode) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            version,
            progress: Mutex::new(UpdateProgress {
                version: version.to_string(),
                mode,
                stage: UpdateStage::Preparing,
                received_bytes: 0,
                total_bytes: 0,
                error: None,
            }),
            package: Mutex::default(),
        }
    }

    fn progress(&self) -> UpdateProgress {
        self.progress.lock().unwrap().clone()
    }

    fn report(&self, stage: UpdateStage, received_bytes: u64, total_bytes: u64) {
        let mut progress = self.progress.lock().unwrap();
        progress.stage = stage;
        progress.received_bytes = received_bytes;
        progress.total_bytes = total_bytes;
    }

    fn finish(&self, result: anyhow::Result<()>) {
        self.package.lock().unwrap().take();
        let mut progress = self.progress.lock().unwrap();
        match result {
            Ok(()) => progress.stage = UpdateStage::Succeeded,
            Err(error) => {
                progress.stage = UpdateStage::Failed;
                progress.error = Some(format!("{error:#}"));
            }
        }
    }
}

#[derive(Default)]
pub struct CoreUpdates {
    releases: Releases,
    updates: DashMap<DeviceKey, Arc<Update>>,
}

impl std::fmt::Debug for CoreUpdates {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CoreUpdates")
            .field("updates", &self.updates.len())
            .finish_non_exhaustive()
    }
}

impl CoreUpdates {
    pub fn releases(&self) -> &Releases {
        &self.releases
    }

    /// Progress of the last update since this server started.
    pub fn progress(&self, user_id: UserIdInDb, machine_id: uuid::Uuid) -> Option<UpdateProgress> {
        self.updates
            .get(&(user_id, machine_id))
            .map(|update| update.progress())
    }

    /// Reads from the package offered to a device. The caller must have
    /// established that the request comes from that device.
    pub(crate) fn read_chunk(
        &self,
        device: DeviceKey,
        update_id: &str,
        offset: u64,
        length: u32,
    ) -> anyhow::Result<Vec<u8>> {
        ensure!(length <= MAX_CHUNK_SIZE, "chunk is too large");
        let package = self
            .updates
            .get(&device)
            .filter(|update| update.id == update_id)
            .and_then(|update| update.package.lock().unwrap().clone())
            .context("no such update package")?;
        let start = usize::try_from(offset)?;
        let end = start
            .checked_add(length as usize)
            .context("invalid chunk")?;
        let chunk = package.bytes().get(start..end).context("invalid chunk")?;
        Ok(chunk.to_vec())
    }

    /// Claims the device for a new update.
    fn register(
        &self,
        device: DeviceKey,
        version: ReleaseVersion,
        mode: UpdateMode,
    ) -> Result<Arc<Update>, StartError> {
        let update = Arc::new(Update::new(version, mode));
        match self.updates.entry(device) {
            dashmap::Entry::Occupied(mut current) => {
                if !current.get().progress().stage.is_finished() {
                    return Err(StartError::InProgress);
                }
                current.insert(update.clone());
            }
            dashmap::Entry::Vacant(vacant) => {
                vacant.insert(update.clone());
            }
        }
        Ok(update)
    }
}

/// Starts to update a connected device and returns its initial progress.
pub async fn start(
    manager: &Arc<ClientManager>,
    user_id: UserIdInDb,
    machine_id: uuid::Uuid,
    version: ReleaseVersion,
    mode: UpdateMode,
) -> Result<UpdateProgress, StartError> {
    let heartbeat = match manager.get_session_by_machine_id(user_id, &machine_id) {
        Some(session) => session.get_heartbeat_req().await,
        None => None,
    }
    .ok_or(StartError::NotConnected)?;
    let support = check_support(&heartbeat, version, mode).map_err(StartError::Refused)?;

    let device = (user_id, machine_id);
    let update = manager.core_updates().register(device, version, mode)?;
    tracing::info!(user_id, %machine_id, %version, ?mode, "updating core");
    let driver = Driver {
        manager: Arc::downgrade(manager),
        device,
        update: update.clone(),
        artifact: support.artifact,
        runtime_id: heartbeat.inst_id.map(Into::into),
    };
    // This ends by itself once the client manager is gone.
    tokio::spawn(async move {
        let result = driver.run().await;
        match &result {
            Ok(()) => tracing::info!(user_id, %machine_id, %version, "core updated"),
            Err(error) => {
                let error = format_args!("{error:#}");
                tracing::warn!(user_id, %machine_id, %version, %error, "core update failed");
            }
        }
        driver.update.finish(result);
    });
    Ok(update.progress())
}

/// Turns away requests that the device is known to refuse.
fn check_support(
    heartbeat: &HeartbeatRequest,
    version: ReleaseVersion,
    mode: UpdateMode,
) -> Result<RemoteUpdateSupport, String> {
    let support = heartbeat
        .remote_update
        .clone()
        .ok_or("this device does not support remote updates")?;
    let allowed = match mode {
        UpdateMode::Download => support.allow_download,
        UpdateMode::Deliver => support.allow_delivery,
    };
    if support.blocker() != Blocker::None {
        let blocker = support.blocker().as_str_name();
        return Err(format!("this device cannot be updated remotely: {blocker}"));
    }
    if !allowed {
        return Err("this device does not allow this kind of update".to_owned());
    }
    let current = &heartbeat.easytier_version;
    if ReleaseVersion::of_build(current).is_ok_and(|current| current >= version) {
        return Err(format!("this device already runs {current}"));
    }
    Ok(support)
}

/// Follows one update from the lookup of the release to the restarted device.
struct Driver {
    manager: Weak<ClientManager>,
    device: DeviceKey,
    update: Arc<Update>,
    artifact: String,
    /// Changes when the device restarts.
    runtime_id: Option<uuid::Uuid>,
}

impl Driver {
    async fn run(&self) -> anyhow::Result<()> {
        let mode = self.update.progress().mode;
        let package = self.prepare(mode).await?;
        self.request_update(mode, &package).await?;
        self.wait_for_restart().await
    }

    fn manager(&self) -> anyhow::Result<Arc<ClientManager>> {
        self.manager.upgrade().context("the server is stopping")
    }

    fn session(&self) -> anyhow::Result<Option<Arc<Session>>> {
        let (user_id, machine_id) = self.device;
        Ok(self
            .manager()?
            .get_session_by_machine_id(user_id, &machine_id))
    }

    async fn prepare(&self, mode: UpdateMode) -> anyhow::Result<Package> {
        let manager = self.manager()?;
        let releases = manager.core_updates().releases();
        let release = releases.find(self.update.version).await?;
        let package = release.package(&self.artifact)?.clone();
        self.update.report(UpdateStage::Preparing, 0, package.size);
        if mode == UpdateMode::Deliver {
            let progress = |received| {
                self.update
                    .report(UpdateStage::Preparing, received, package.size)
            };
            let data = releases.download(&package, progress).await?;
            *self.update.package.lock().unwrap() = Some(data);
        }
        Ok(package)
    }

    async fn request_update(&self, mode: UpdateMode, package: &Package) -> anyhow::Result<()> {
        let request = StartUpdateRequest {
            update_id: self.update.id.clone(),
            version: self.update.version.to_string(),
            source: match mode {
                UpdateMode::Download => PackageSource::Release,
                UpdateMode::Deliver => PackageSource::ConfigServer,
            }
            .into(),
            package_size: package.size,
            package_sha256: package.sha256.clone(),
        };
        let mut attempt = 1;
        loop {
            let session = self.session()?.context("the device disconnected")?;
            let result = session
                .scoped_client::<UpdateRpcClientFactory<BaseController>>()
                .start_update(BaseController::default(), request.clone())
                .await;
            match result {
                Ok(_) => break,
                // The device ignores a repeated request, so a lost answer is fine.
                Err(rpc_types::error::Error::Timeout(_)) if attempt < START_ATTEMPTS => {
                    attempt += 1;
                }
                Err(error) => return Err(error).context("the device refused the update"),
            }
        }
        self.update
            .report(UpdateStage::Downloading, 0, package.size);
        Ok(())
    }

    async fn wait_for_restart(&self) -> anyhow::Result<()> {
        let mut last_answer = Instant::now();
        while last_answer.elapsed() < OFFLINE_TIMEOUT {
            tokio::time::sleep(POLL_INTERVAL).await;
            let Some(session) = self.session()? else {
                continue;
            };
            let Some(heartbeat) = session.get_heartbeat_req().await else {
                continue;
            };
            if heartbeat.inst_id.map(uuid::Uuid::from) != self.runtime_id {
                return check_restarted(&heartbeat, self.update.version);
            }
            let status = session
                .scoped_client::<UpdateRpcClientFactory<BaseController>>()
                .get_update_status(BaseController::default(), GetUpdateStatusRequest {})
                .await;
            // The device may be about to restart or to reconnect.
            let Ok(status) = status else {
                continue;
            };
            last_answer = Instant::now();
            self.follow(status)?;
        }
        bail!("the device did not come back")
    }

    fn follow(&self, status: GetUpdateStatusResponse) -> anyhow::Result<()> {
        ensure!(
            status.update_id == self.update.id,
            "the device is no longer working on this update"
        );
        let stage = match status.state() {
            UpdateState::Idle | UpdateState::Downloading => UpdateStage::Downloading,
            UpdateState::Installing => UpdateStage::Installing,
            UpdateState::Restarting => UpdateStage::Restarting,
            UpdateState::Failed => bail!(status.error),
        };
        if stage != UpdateStage::Downloading {
            self.update.package.lock().unwrap().take();
        }
        self.update
            .report(stage, status.received_bytes, status.total_bytes);
        Ok(())
    }
}

/// A restarted device has a new runtime id, whether or not it was updated.
fn check_restarted(heartbeat: &HeartbeatRequest, version: ReleaseVersion) -> anyhow::Result<()> {
    let running = &heartbeat.easytier_version;
    ensure!(
        ReleaseVersion::of_build(running).is_ok_and(|running| running == version),
        "the device restarted, but still runs {running}"
    );
    Ok(())
}
