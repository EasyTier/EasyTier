use axum::{Router, routing::get};
use easytier::{
    instance::factory::native_instance_manager,
    proto::rpc::standalone::{runtime_udp_tunnel_dialer, runtime_udp_tunnel_listener},
    web_client::DefaultHooks,
};
use easytier_core::management::{
    UnsupportedConfigFileStorage, UnsupportedLoggerControl, UpdateControl, UpdatePackageReader,
    WebClient, WebClientConfig,
};
use sha2::{Digest as _, Sha256};

use crate::{FeatureFlags, client_manager::HeartbeatPolicy, db::Db, webhook::WebhookConfig};

use super::*;

const TOKEN: &str = "update-token";
const ARTIFACT: &str = "linux-x86_64";
const OLD_VERSION: &str = "2.7.0-abcdef";
const NEW_VERSION: &str = "2.8.0";

fn new_version() -> ReleaseVersion {
    NEW_VERSION.parse().unwrap()
}

fn support() -> RemoteUpdateSupport {
    RemoteUpdateSupport {
        artifact: ARTIFACT.to_owned(),
        allow_download: true,
        allow_delivery: true,
        ..Default::default()
    }
}

/// Stands in for the part of a device that replaces the program.
#[derive(Default)]
struct Updater {
    status: Arc<Mutex<GetUpdateStatusResponse>>,
    request: Mutex<Option<StartUpdateRequest>>,
    received: Arc<Mutex<Vec<u8>>>,
    /// The update fails for this reason.
    error: Option<&'static str>,
}

impl UpdateControl for Updater {
    fn support(&self) -> RemoteUpdateSupport {
        support()
    }

    fn start(
        &self,
        request: StartUpdateRequest,
        package: Arc<dyn UpdatePackageReader>,
    ) -> anyhow::Result<()> {
        *self.request.lock().unwrap() = Some(request.clone());
        if let Some(error) = self.error {
            self.status.lock().unwrap().update_id = request.update_id;
            self.finish(UpdateState::Failed, error);
            return Ok(());
        }
        let (status, received) = (self.status.clone(), self.received.clone());
        tokio::spawn(async move {
            if request.source() == PackageSource::ConfigServer {
                let mut data = Vec::new();
                while (data.len() as u64) < request.package_size {
                    let offset = data.len() as u64;
                    let length = (request.package_size - offset).min(16 * 1024) as u32;
                    let timeout = Duration::from_secs(5);
                    let chunk = package.read_chunk(&request.update_id, offset, length, timeout);
                    data.extend(chunk.await.unwrap());
                }
                *received.lock().unwrap() = data;
            }
            *status.lock().unwrap() = GetUpdateStatusResponse {
                update_id: request.update_id,
                state: UpdateState::Restarting.into(),
                ..Default::default()
            };
        });
        Ok(())
    }

    fn status(&self) -> GetUpdateStatusResponse {
        self.status.lock().unwrap().clone()
    }
}

impl Updater {
    fn finish(&self, state: UpdateState, error: &str) {
        let mut status = self.status.lock().unwrap();
        status.state = state.into();
        status.error = error.to_owned();
    }
}

struct Server {
    manager: Arc<ClientManager>,
    url: url::Url,
    user_id: UserIdInDb,
    machine_id: uuid::Uuid,
    package: Vec<u8>,
}

impl Server {
    /// Offers the new version from a local web server.
    async fn start() -> Self {
        easytier::utils::init_crypto_provider();
        let db = Db::memory_db().await;
        let user_id = db.auto_create_user(TOKEN).await.unwrap().id;
        let mut manager = ClientManager::new(
            db,
            None,
            HeartbeatPolicy::from_millis(0, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            Arc::new(WebhookConfig::new(None, None, None, None, None)),
        );
        let listener = runtime_udp_tunnel_listener(
            "udp://127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        );
        let url = manager.add_listener(listener).await.unwrap();

        let package: Vec<u8> = (0..100_000u32).map(|i| (i * 7 / 3) as u8).collect();
        let body = package.clone();
        let app = Router::new().route("/package.zip", get(async move || body));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let offer = Package {
            size: package.len() as u64,
            sha256: format!("{:x}", Sha256::digest(&package)),
            url: format!("http://{address}/package.zip"),
        };
        let releases = manager.core_updates().releases();
        releases.remember(new_version(), ARTIFACT, offer).await;

        Self {
            manager: Arc::new(manager),
            url,
            user_id,
            machine_id: uuid::Uuid::new_v4(),
            package,
        }
    }

    /// Id that the device got when it last started.
    async fn runtime_id(&self) -> Option<uuid::Uuid> {
        let session = self
            .manager
            .get_session_by_machine_id(self.user_id, &self.machine_id)?;
        session.get_heartbeat_req().await?.inst_id.map(Into::into)
    }

    /// Starts the device and waits until it is connected.
    async fn connect(&self, version: &str, updater: Arc<Updater>) -> impl Sized + use<> {
        let previous = self.runtime_id().await;
        let client = WebClient::new(
            runtime_udp_tunnel_dialer(self.url.clone()),
            WebClientConfig {
                token: TOKEN.to_owned(),
                machine_id: self.machine_id,
                hostname: "device".to_owned(),
                device_os: Default::default(),
                easytier_version: version.to_owned(),
                secure_mode: false,
            },
            Arc::new(native_instance_manager()),
            Arc::new(DefaultHooks),
            Arc::new(UnsupportedConfigFileStorage),
            Arc::new(UnsupportedLoggerControl),
            Some(updater),
        );
        eventually(async || self.runtime_id().await.filter(|id| Some(*id) != previous)).await;
        client
    }

    async fn start_update(&self, mode: UpdateMode) -> Result<UpdateProgress, StartError> {
        start(
            &self.manager,
            self.user_id,
            self.machine_id,
            new_version(),
            mode,
        )
        .await
    }

    async fn wait_for_stage(&self, stage: UpdateStage) -> UpdateProgress {
        eventually(async || {
            self.manager
                .core_updates()
                .progress(self.user_id, self.machine_id)
                .filter(|progress| progress.stage == stage)
        })
        .await
    }
}

async fn eventually<T>(mut attempt: impl AsyncFnMut() -> Option<T>) -> T {
    let result = async {
        loop {
            if let Some(result) = attempt().await {
                break result;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), result)
        .await
        .unwrap()
}

#[tokio::test]
async fn an_update_is_delivered_and_followed_until_the_device_is_back() {
    let server = Server::start().await;
    let updater = Arc::new(Updater::default());
    let not_connected = server.start_update(UpdateMode::Deliver).await;
    assert!(matches!(not_connected, Err(StartError::NotConnected)));

    let client = server.connect(OLD_VERSION, updater.clone()).await;
    let progress = server.start_update(UpdateMode::Deliver).await.unwrap();
    assert_eq!(progress.stage, UpdateStage::Preparing);
    let repeated = server.start_update(UpdateMode::Download).await;
    assert!(matches!(repeated, Err(StartError::InProgress)));

    server.wait_for_stage(UpdateStage::Restarting).await;
    let request = updater.request.lock().unwrap().clone().unwrap();
    assert_eq!(request.version, NEW_VERSION);
    assert_eq!(request.source(), PackageSource::ConfigServer);
    assert_eq!(*updater.received.lock().unwrap(), server.package);
    // The package is no longer offered once the device has it.
    let device = (server.user_id, server.machine_id);
    let updates = server.manager.core_updates();
    let chunk = updates.read_chunk(device, &request.update_id, 0, 1);
    assert!(chunk.is_err());

    drop(client);
    let _client = server.connect("2.8.0-123456", Arc::default()).await;
    let progress = server.wait_for_stage(UpdateStage::Succeeded).await;
    assert_eq!(progress.error, None);
    let repeated = server.start_update(UpdateMode::Deliver).await;
    assert!(matches!(repeated, Err(StartError::Refused(_))));
}

#[tokio::test]
async fn failures_are_reported_and_can_be_retried() {
    let server = Server::start().await;
    let updater = Arc::new(Updater {
        error: Some("the disk is full"),
        ..Default::default()
    });
    let client = server.connect(OLD_VERSION, updater.clone()).await;
    server.start_update(UpdateMode::Download).await.unwrap();
    let progress = server.wait_for_stage(UpdateStage::Failed).await;
    assert_eq!(progress.error.as_deref(), Some("the disk is full"));
    let request = updater.request.lock().unwrap().clone().unwrap();
    assert_eq!(request.source(), PackageSource::Release);
    assert!(updater.received.lock().unwrap().is_empty());
    drop(client);

    // This time the device comes back with the version that it had before.
    let client = server.connect(OLD_VERSION, Arc::default()).await;
    server.start_update(UpdateMode::Download).await.unwrap();
    server.wait_for_stage(UpdateStage::Restarting).await;
    drop(client);
    let _client = server.connect(OLD_VERSION, Arc::default()).await;
    let progress = server.wait_for_stage(UpdateStage::Failed).await;
    let error = progress.error.unwrap();
    assert!(error.contains("still runs 2.7.0"), "{error}");
}

#[test]
fn updates_that_the_device_would_refuse_are_not_started() {
    let heartbeat = |easytier_version: &str, remote_update| HeartbeatRequest {
        easytier_version: easytier_version.to_owned(),
        remote_update,
        ..Default::default()
    };
    let check = |heartbeat, mode| check_support(&heartbeat, new_version(), mode);
    let (download, deliver) = (UpdateMode::Download, UpdateMode::Deliver);

    assert!(check(heartbeat(OLD_VERSION, Some(support())), deliver).is_ok());
    // Test builds may not have a release version.
    assert!(check(heartbeat("unknown", Some(support())), download).is_ok());
    assert!(check(heartbeat(OLD_VERSION, None), download).is_err());
    assert!(check(heartbeat("2.8.0-abcdef", Some(support())), download).is_err());
    assert!(check(heartbeat("2.9.0", Some(support())), download).is_err());

    let download_only = RemoteUpdateSupport {
        allow_delivery: false,
        ..support()
    };
    assert!(
        check(
            heartbeat(OLD_VERSION, Some(download_only.clone())),
            download
        )
        .is_ok()
    );
    assert!(check(heartbeat(OLD_VERSION, Some(download_only)), deliver).is_err());
    let disabled = RemoteUpdateSupport {
        blocker: Blocker::Disabled.into(),
        ..Default::default()
    };
    let error = check(heartbeat(OLD_VERSION, Some(disabled)), download).unwrap_err();
    assert!(error.contains("DISABLED"), "{error}");
}

#[test]
fn a_package_is_readable_only_by_its_device_during_its_update() {
    let updates = CoreUpdates::default();
    let device = (1, uuid::Uuid::new_v4());
    let update = updates
        .register(device, new_version(), UpdateMode::Deliver)
        .unwrap();
    let read = |device, id: &str, offset, length| updates.read_chunk(device, id, offset, length);
    assert!(read(device, &update.id, 0, 4).is_err());

    *update.package.lock().unwrap() = Some(PackageData::from_bytes(b"package".to_vec()));
    assert_eq!(read(device, &update.id, 2, 4).unwrap(), b"ckag");
    assert!(read(device, &update.id, 4, 4).is_err());
    assert!(read(device, &update.id, u64::MAX, 4).is_err());
    assert!(read(device, &update.id, 0, MAX_CHUNK_SIZE + 1).is_err());
    assert!(read(device, "another update", 0, 4).is_err());
    assert!(read((2, device.1), &update.id, 0, 4).is_err());
    assert!(read((1, uuid::Uuid::new_v4()), &update.id, 0, 4).is_err());

    update.finish(Ok(()));
    assert!(read(device, &update.id, 0, 4).is_err());
}
