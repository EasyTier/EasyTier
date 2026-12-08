use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};

use easytier_proto::{
    api::manage::ConfigConfirmOptions,
    web::{ConfigStatus, HeartbeatRequest, HeartbeatResponse, config_status::Phase},
};
use tokio::{sync::OnceCell, task::JoinHandle};
use uuid::Uuid;

use super::{ConfigFileStorage, ConfirmWindow, InstanceMutationHooks};
use crate::{
    config::toml::{ConfigLoader as _, TomlConfig},
    instance::{
        CoreInstance, CoreInstanceHost, CoreInstanceState,
        manager::{ConfigFileControl, ConfigFilePermission, InstanceFactory, InstanceManager},
    },
};

const STATUS_FILE: &str = ".commit-confirm.json";

type Lkg<I> = HashMap<Uuid, (Arc<I>, TomlConfig, ConfigFileControl)>;

struct Pending<I> {
    lkg: Lkg<I>,
    files: HashMap<PathBuf, Option<Vec<u8>>>,
    timer: JoinHandle<()>,
    heartbeat_sent: bool,
}

struct State<I> {
    pending: Option<Pending<I>>,
    status: Option<ConfigStatus>,
}

pub(crate) struct ConfigConfirm<F: InstanceFactory> {
    me: Weak<Self>,
    instances: Arc<InstanceManager<F>>,
    hooks: Arc<dyn InstanceMutationHooks>,
    storage: Arc<dyn ConfigFileStorage>,
    state: Mutex<State<F::Instance>>,
    window: Arc<tokio::sync::RwLock<()>>,
    recovered: OnceCell<()>,
}

impl<F, H> ConfigConfirm<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()>,
    F::Error: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static,
    H: CoreInstanceHost,
{
    pub(crate) fn new(
        instances: Arc<InstanceManager<F>>,
        hooks: Arc<dyn InstanceMutationHooks>,
        storage: Arc<dyn ConfigFileStorage>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            instances,
            hooks,
            storage,
            state: Mutex::new(State {
                pending: None,
                status: None,
            }),
            window: Default::default(),
            recovered: OnceCell::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State<CoreInstance<H>>> {
        self.state.lock().expect("commit-confirm lock poisoned")
    }

    pub(crate) async fn fill_heartbeat(&self, request: &mut HeartbeatRequest) {
        let marker = self.instances.config_dir().map(|dir| dir.join(STATUS_FILE));
        self.recovered
            .get_or_init(|| async {
                if let Some(path) = marker
                    && let Ok(Some(bytes)) = self.storage.read(&path).await
                    && let Ok(status) = serde_json::from_slice(&bytes)
                {
                    self.lock().status.get_or_insert(status);
                }
            })
            .await;
        let mut state = self.lock();
        if let Some(pending) = state.pending.as_mut()
            && self.window.try_write().is_ok()
            && self.health(&pending.lkg) == Ok(true)
        {
            pending.heartbeat_sent = true;
        }
        request.support_config_confirm = Some(true);
        request.config_status = state.status.clone();
    }

    fn health(&self, lkg: &Lkg<CoreInstance<H>>) -> Result<bool, String> {
        let mut started = self.instances.instances();
        started.retain(|i| {
            !lkg.get(&i.instance_id())
                .is_some_and(|(old, ..)| Arc::ptr_eq(old, i))
        });
        if let Some(failed) = started
            .iter()
            .find(|i| i.state() == CoreInstanceState::Stopped)
        {
            return Err(failed.latest_error().unwrap_or_default());
        }
        Ok(started
            .iter()
            .all(|i| i.state() == CoreInstanceState::Running))
    }

    fn failure(&self) -> Option<String> {
        self.health(&self.lock().pending.as_ref()?.lkg).err()
    }

    pub(crate) async fn on_heartbeat_response(&self, response: &HeartbeatResponse) {
        let Some(revision) = response.confirm_config_revision.as_deref() else {
            return;
        };
        let _window = self.window.write().await;
        let lock = self.instances.mutation_lock();
        let _mutation = lock.lock().await;
        let files = {
            let state = &mut *self.lock();
            let Some(status) = state.status.as_mut() else {
                return;
            };
            let files = if status.revision == revision {
                let Some(pending) = state
                    .pending
                    .take_if(|p| p.heartbeat_sent && self.health(&p.lkg) == Ok(true))
                else {
                    return;
                };
                pending.timer.abort();
                pending.files
            } else if status.phase() == Phase::RolledBack && state.pending.is_none() {
                *status = ConfigStatus {
                    revision: revision.to_owned(),
                    ..Default::default()
                };
                HashMap::new()
            } else {
                return;
            };
            status.set_phase(Phase::Applied);
            status.applied_at = chrono::Utc::now().timestamp();
            files
        };
        for (path, contents) in files {
            let result = match contents {
                Some(contents) => self.storage.write(&path, &contents).await,
                None => self.storage.remove(&path).await,
            };
            if let Err(error) = result {
                tracing::warn!(%error, path = %path.display(), "failed to persist confirmed config");
            }
        }
        self.set_marker(None).await;
    }

    async fn rollback(&self, deadline_passed: bool) -> bool {
        let _window = self.window.write().await;
        let lock = self.instances.mutation_lock();
        let _mutation = lock.lock().await;
        let failure = self.failure();
        if failure.is_none() && !deadline_passed {
            return false;
        }
        let Some((status, lkg)) = ({
            let state = &mut *self.lock();
            state.pending.take().map(|pending| {
                let status = state.status.get_or_insert_default();
                status.set_phase(Phase::RolledBack);
                (status.reason, status.message) = match failure {
                    Some(error) => ("startup_failed".to_owned(), error),
                    None => ("confirm_timeout".to_owned(), String::new()),
                };
                (status.clone(), pending.lkg)
            })
        }) else {
            return true;
        };
        tracing::warn!(?status, "rolling back unconfirmed configuration");
        for instance in self.instances.instances() {
            let id = instance.instance_id();
            if lkg.get(&id).is_some_and(|(old, config, _)| {
                Arc::ptr_eq(old, &instance)
                    && instance.toml_config().map(|c| c.dump()) == Some(config.dump())
            }) {
                continue;
            }
            if let Err(error) = self.instances.delete_network_instances([id]).await {
                tracing::warn!(%error, %id, "failed to stop provisional instance");
            }
            if !lkg.contains_key(&id) {
                let _ = self.hooks.post_remove_network_instances(&[id]).await;
            }
        }
        for (id, (_, config, control)) in lkg {
            if self.instances.instance(id).is_some() {
                continue;
            }
            match self.instances.run_network_instance(config, control) {
                Ok(_) => drop(self.hooks.post_run_network_instance(&id).await),
                Err(error) => tracing::warn!(%error, %id, "failed to restore last known good"),
            }
        }
        self.set_marker(Some(&status)).await;
        true
    }

    async fn set_marker(&self, status: Option<&ConfigStatus>) {
        let Some(path) = self.instances.config_dir().map(|dir| dir.join(STATUS_FILE)) else {
            return;
        };
        let result = match status {
            Some(status) => {
                let contents = serde_json::to_vec(status).unwrap_or_default();
                self.storage.write(&path, &contents).await
            }
            None => self.storage.remove(&path).await,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "failed to update commit-confirm marker");
        }
    }

    fn buffered(&self, path: &Path) -> Option<Option<Vec<u8>>> {
        self.lock().pending.as_ref()?.files.get(path).cloned()
    }

    fn buffer(&self, path: &Path, contents: Option<Vec<u8>>) -> bool {
        let mut state = self.lock();
        let Some(pending) = state.pending.as_mut() else {
            return false;
        };
        pending.heartbeat_sent = false;
        pending.files.insert(path.to_owned(), contents);
        true
    }
}

#[async_trait::async_trait]
impl<F, H> ConfigFileStorage for ConfigConfirm<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()>,
    F::Error: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static,
    H: CoreInstanceHost,
{
    async fn inspect(&self, path: &Path) -> ConfigFileControl {
        match self.buffered(path) {
            Some(_) => {
                ConfigFileControl::new(Some(path.to_owned()), ConfigFilePermission::default())
            }
            None => self.storage.inspect(path).await,
        }
    }

    async fn read(&self, path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
        match self.buffered(path) {
            Some(contents) => Ok(contents),
            None => self.storage.read(path).await,
        }
    }

    async fn write(&self, path: &Path, contents: &[u8]) -> anyhow::Result<()> {
        match self.buffer(path, Some(contents.to_vec())) {
            true => Ok(()),
            false => self.storage.write(path, contents).await,
        }
    }

    async fn remove(&self, path: &Path) -> anyhow::Result<()> {
        match self.buffer(path, None) {
            true => Ok(()),
            false => self.storage.remove(path).await,
        }
    }

    async fn begin_confirm(
        &self,
        options: Option<ConfigConfirmOptions>,
    ) -> anyhow::Result<ConfirmWindow> {
        let Some(options) = options.filter(|options| options.confirm_timeout_secs > 0) else {
            return Ok(None);
        };
        let window = self.window.clone().read_owned().await;
        let lock = self.instances.mutation_lock();
        let _mutation = lock.lock().await;
        {
            let state = &mut *self.lock();
            if let Some(status) = &state.status
                && status.revision == options.config_revision
            {
                if status.phase() == Phase::RolledBack {
                    anyhow::bail!("config revision {} was rolled back", status.revision);
                }
                if let Some(pending) = state.pending.as_mut() {
                    pending.heartbeat_sent = false;
                    return Ok(Some(window));
                }
            }
        }
        let me = self.me.upgrade().expect("commit-confirm storage dropped");
        let timeout = Duration::from_secs(options.confirm_timeout_secs.min(3600).into());
        let timer = tokio::spawn(async move {
            let deadline = tokio::time::sleep(timeout);
            tokio::pin!(deadline);
            let mut generation = me.instances.instance_state_generation();
            let mut deadline_passed = false;
            loop {
                if (deadline_passed || me.failure().is_some()) && me.rollback(deadline_passed).await
                {
                    break;
                }
                tokio::select! {
                    () = &mut deadline => deadline_passed = true,
                    next = me.instances.wait_for_instance_state_change(generation) => generation = next,
                }
            }
        });
        let mut status = ConfigStatus {
            revision: options.config_revision,
            phase: Phase::Pending.into(),
            ..Default::default()
        };
        {
            let mut state = self.lock();
            state.status = Some(status.clone());
            let (lkg, files) = match state.pending.take() {
                Some(pending) => {
                    pending.timer.abort();
                    (pending.lkg, pending.files)
                }
                None => {
                    let lkg = self.instances.instances().into_iter().filter_map(|i| {
                        let id = i.instance_id();
                        let config = i.toml_config()?.detached_snapshot();
                        Some((id, (i, config, self.instances.config_control(id)?)))
                    });
                    (lkg.collect(), HashMap::new())
                }
            };
            state.pending = Some(Pending {
                lkg,
                files,
                timer,
                heartbeat_sent: false,
            });
        }
        status.set_phase(Phase::RolledBack);
        status.reason = "process_restarted_before_confirm".to_owned();
        self.set_marker(Some(&status)).await;
        Ok(Some(window))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use easytier_proto::{
        api::manage::{
            NetworkConfig, NetworkingMethod, RunNetworkInstanceRequest, WebClientService,
        },
        rpc_types::controller::BaseController,
    };

    use super::*;
    use crate::{
        host::testkit::{TestDns, TestHost},
        instance::CoreHostAdapters,
        management::ProcessManagementRpc,
        process_runtime::CoreProcessRuntime,
    };

    struct Factory;

    impl InstanceFactory for Factory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(&self, config: TomlConfig, (): ()) -> anyhow::Result<Arc<Self::Instance>> {
            let (packet_sink, _) = tokio::sync::mpsc::channel(16);
            let host = Arc::new(TestHost {
                reject_tcp_bind: Mutex::new(Some("0.0.0.0:11999".parse().unwrap())),
                ..Default::default()
            });
            let runtime = CoreProcessRuntime::new();
            let adapters =
                CoreHostAdapters::new(host, Arc::new(TestDns), Arc::new(packet_sink), runtime);
            CoreInstance::from_toml(config, adapters)
        }
    }

    #[derive(Default)]
    struct Disk(Mutex<HashMap<PathBuf, Vec<u8>>>);

    #[async_trait::async_trait]
    impl ConfigFileStorage for Disk {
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

    #[tokio::test]
    async fn only_confirmed_changes_survive() {
        let dir = PathBuf::from("/commit-confirm");
        let instances =
            Arc::new(InstanceManager::new(Factory, None).with_config_path(Some(dir.clone())));
        let disk = Arc::new(Disk::default());
        let confirm = ConfigConfirm::new(instances.clone(), Arc::new(()), disk.clone());
        let rpc = ProcessManagementRpc::new(instances.clone(), Arc::new(()), confirm.clone());
        let id = Uuid::new_v4();
        let file = dir.join(format!("{id}.toml"));
        let saved = || {
            disk.0
                .lock()
                .unwrap()
                .get(&file)
                .map(|b| String::from_utf8_lossy(b).into_owned())
        };
        let name = || {
            instances
                .config(id)
                .unwrap()
                .get_network_identity()
                .network_name
        };
        let run = |network: &str, revision: &str, confirm_timeout_secs| {
            let request = RunNetworkInstanceRequest {
                inst_id: Some(id.into()),
                config: Some(NetworkConfig {
                    network_name: Some(network.to_owned()),
                    listener_urls: match network {
                        "broken" => vec!["tcp://0.0.0.0:11999".to_owned()],
                        _ => vec![],
                    },
                    networking_method: Some(NetworkingMethod::Standalone.into()),
                    ..Default::default()
                }),
                overwrite: true,
                confirm: Some(ConfigConfirmOptions {
                    config_revision: revision.to_owned(),
                    confirm_timeout_secs,
                }),
                ..Default::default()
            };
            rpc.run_network_instance(BaseController::default(), request)
        };
        let heartbeat = async || {
            let mut request = HeartbeatRequest::default();
            confirm.fill_heartbeat(&mut request).await;
            request.config_status.unwrap_or_default()
        };
        let confirm_revision = async |revision: &str| {
            let response = HeartbeatResponse {
                confirm_config_revision: Some(revision.to_owned()),
                ..Default::default()
            };
            confirm.on_heartbeat_response(&response).await
        };
        let after_restart = async || {
            let restarted = ConfigConfirm::new(instances.clone(), Arc::new(()), disk.clone());
            let mut request = HeartbeatRequest::default();
            restarted.fill_heartbeat(&mut request).await;
            request.config_status
        };
        let rolled_back = async |network, revision| {
            let retries = async {
                while heartbeat().await.phase() != Phase::RolledBack {
                    let _ = run(network, revision, 1).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), retries)
                .await
                .unwrap();
            heartbeat().await
        };

        run("first", "rev-1", 30).await.unwrap();
        let status = heartbeat().await;
        assert_eq!(
            (status.revision.as_str(), status.phase()),
            ("rev-1", Phase::Pending)
        );
        assert_eq!(saved(), None);
        let confirmed = async {
            while saved().is_none() {
                confirm_revision("rev-1").await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), confirmed)
            .await
            .unwrap();
        assert!(saved().unwrap().contains("first"));
        let status = heartbeat().await;
        assert_eq!(status.phase(), Phase::Applied);
        assert!(chrono::Utc::now().timestamp() - status.applied_at < 60);

        run("broken", "rev-2", 30).await.unwrap();
        let status = rolled_back("broken", "rev-2").await;
        assert_eq!(status.reason, "startup_failed");
        assert!(status.message.contains("11999"));
        assert_eq!(name(), "first");
        assert!(saved().unwrap().contains("first"));
        assert!(run("broken", "rev-2", 30).await.is_err());
        assert_eq!(after_restart().await, Some(status));

        run("second", "rev-3", 1).await.unwrap();
        assert_eq!(name(), "second");
        let status = rolled_back("second", "rev-3").await;
        assert_eq!(status.reason, "confirm_timeout");
        assert_eq!(name(), "first");
        assert!(saved().unwrap().contains("first"));

        confirm_revision("rev-1").await;
        let status = heartbeat().await;
        assert_eq!(
            (status.revision.as_str(), status.phase()),
            ("rev-1", Phase::Applied)
        );
        assert_eq!(after_restart().await, None);

        let options = ConfigConfirmOptions {
            config_revision: "rev-4".to_owned(),
            confirm_timeout_secs: 30,
        };
        let applying = confirm.begin_confirm(Some(options)).await.unwrap();
        heartbeat().await;
        drop(applying);
        confirm_revision("rev-4").await;
        assert_eq!(heartbeat().await.phase(), Phase::Pending);
    }
}
