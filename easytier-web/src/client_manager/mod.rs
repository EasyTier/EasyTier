#[cfg(test)]
mod listener_tests;
mod managed_config;
mod runtime_reconcile;
pub mod session;
pub mod storage;

use std::time::Duration;
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};

use dashmap::DashMap;
use easytier::proto::{
    api::{
        config::ConfigRpc,
        manage::{GetNetworkInstanceConfigRequest, NetworkConfig, WebClientService},
    },
    rpc_types::controller::BaseController,
    web::{HeartbeatRequest, HeartbeatResponse},
};
use easytier_core::{
    config::toml::ConfigSource,
    management::{
        config_source_from_rpc,
        remote_client::{
            self, PersistentConfig as _, RemoteClientError, RemoteClientManager, Storage as _,
        },
    },
    socket::SocketListener,
    tunnel::{Tunnel, web_security},
};
use maxminddb::geoip2;
use session::{Location, ManagedConfigPersistedChange, Session};
use storage::{Storage, StorageToken};

use crate::FeatureFlags;
use crate::webhook::{ManagedNetworkConfig, SharedWebhookConfig};
use tokio::task::JoinSet;

use crate::db::{Db, UserIdInDb, entity::user_running_network_configs};

pub(crate) use managed_config::ManagedConfigError;

const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(3_500);
const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const MAX_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const MIN_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(120);
const HEARTBEAT_TIMEOUT_MARGIN: Duration = Duration::from_secs(5);
const MAX_PENDING_HANDSHAKES: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub(crate) struct HeartbeatPolicy {
    interval: Duration,
    timeout: Duration,
}

impl Default for HeartbeatPolicy {
    fn default() -> Self {
        Self {
            interval: DEFAULT_HEARTBEAT_INTERVAL,
            timeout: DEFAULT_HEARTBEAT_TIMEOUT,
        }
    }
}

impl HeartbeatPolicy {
    pub(crate) fn from_millis(interval_ms: u64, timeout_ms: u64) -> anyhow::Result<Self> {
        let interval = if interval_ms == 0 {
            DEFAULT_HEARTBEAT_INTERVAL
        } else {
            Duration::from_millis(interval_ms)
        };
        let timeout = Duration::from_millis(timeout_ms);
        if !(MIN_HEARTBEAT_INTERVAL..=MAX_HEARTBEAT_INTERVAL).contains(&interval) {
            anyhow::bail!("heartbeat interval must be between 1000 and 60000 milliseconds");
        }
        if !(MIN_HEARTBEAT_TIMEOUT..=MAX_HEARTBEAT_TIMEOUT).contains(&timeout) {
            anyhow::bail!("heartbeat timeout must be between 5000 and 120000 milliseconds");
        }
        if timeout < interval.saturating_add(HEARTBEAT_TIMEOUT_MARGIN) {
            anyhow::bail!(
                "heartbeat timeout must exceed the interval by at least 5000 milliseconds"
            );
        }
        Ok(Self { interval, timeout })
    }

    fn response(self) -> HeartbeatResponse {
        HeartbeatResponse {
            heartbeat_interval_ms: Some(self.interval.as_millis() as u32),
            heartbeat_timeout_ms: Some(self.timeout.as_millis() as u32),
        }
    }

    fn session_rx_timeout(self) -> Duration {
        Duration::from_secs(30).max(self.timeout.saturating_add(HEARTBEAT_TIMEOUT_MARGIN))
    }

    fn legacy_response_delay(self) -> Duration {
        self.interval.min(DEFAULT_HEARTBEAT_INTERVAL)
    }
}

#[derive(rust_embed::Embed)]
#[folder = "resources/"]
#[include = "geoip2-cn.mmdb"]
struct GeoipDb;

fn load_geoip_db(geoip_db: Option<String>) -> Option<maxminddb::Reader<Vec<u8>>> {
    if let Some(path) = geoip_db {
        match maxminddb::Reader::open_readfile(&path) {
            Ok(reader) => {
                tracing::info!("Successfully loaded GeoIP2 database from {}", path);
                Some(reader)
            }
            Err(err) => {
                tracing::debug!("Failed to load GeoIP2 database from {}: {}", path, err);
                None
            }
        }
    } else {
        let db = GeoipDb::get("geoip2-cn.mmdb").unwrap();
        let reader = maxminddb::Reader::from_source(db.data.to_vec()).ok()?;
        tracing::info!("Successfully loaded GeoIP2 database from embedded file");
        Some(reader)
    }
}

#[derive(Debug)]
pub struct ClientManager {
    tasks: JoinSet<()>,

    listeners_cnt: Arc<AtomicU32>,
    next_session_epoch: Arc<AtomicU64>,

    client_sessions: Arc<DashMap<url::Url, Arc<Session>>>,
    storage: Storage,

    feature_flags: Arc<FeatureFlags>,
    webhook_config: SharedWebhookConfig,

    geoip_db: Arc<Option<maxminddb::Reader<Vec<u8>>>>,
    heartbeat_policy: HeartbeatPolicy,
}

impl ClientManager {
    pub fn new(
        db: Db,
        geoip_db: Option<String>,
        heartbeat_policy: HeartbeatPolicy,
        feature_flags: Arc<FeatureFlags>,
        webhook_config: SharedWebhookConfig,
    ) -> Self {
        let client_sessions = Arc::new(DashMap::new());
        let sessions: Arc<DashMap<url::Url, Arc<Session>>> = client_sessions.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                Self::prune_sessions(&sessions).await;
            }
        });
        ClientManager {
            tasks,

            listeners_cnt: Arc::new(AtomicU32::new(0)),
            next_session_epoch: Arc::new(AtomicU64::new(0)),

            client_sessions,
            storage: Storage::new(db),
            feature_flags,
            webhook_config,

            geoip_db: Arc::new(load_geoip_db(geoip_db)),
            heartbeat_policy,
        }
    }

    async fn prune_sessions(sessions: &DashMap<url::Url, Arc<Session>>) {
        // Release the map guards before reading session state or stopping RPC tasks.
        let snapshot = sessions
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect::<Vec<_>>();
        for (client_url, session) in snapshot {
            if session.is_running() && !session.is_superseded().await {
                continue;
            }
            // A reconnect may have reused the URL since the snapshot was taken.
            sessions.remove_if(&client_url, |_, current| Arc::ptr_eq(current, &session));
            session.stop().await;
        }
    }

    pub async fn add_listener<L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static>(
        &mut self,
        mut listener: L,
    ) -> Result<url::Url, anyhow::Error> {
        listener.listen().await?;
        let local_url = listener.local_url();
        self.listeners_cnt.fetch_add(1, Ordering::Relaxed);
        let sessions = self.client_sessions.clone();
        let storage = self.storage.weak_ref();
        let next_session_epoch = self.next_session_epoch.clone();
        let geoip_db = self.geoip_db.clone();
        let heartbeat_policy = self.heartbeat_policy;
        let feature_flags = self.feature_flags.clone();
        let webhook_config = self.webhook_config.clone();
        self.tasks.spawn(async move {
            let mut handshakes = JoinSet::new();
            loop {
                // Some listeners include a WebSocket upgrade in accept(). Keep
                // that future alive while processing completed handshakes.
                let accepting = easytier_core::socket::retry::accept_with_rebind(&mut listener);
                tokio::pin!(accepting);
                loop {
                    let result = tokio::select! {
                        accepted = &mut accepting, if handshakes.len() < MAX_PENDING_HANDSHAKES => {
                            let tunnel = accepted;
                            handshakes.spawn(web_security::accept_or_upgrade_server_tunnel(tunnel));
                            break;
                        }
                        result = handshakes.join_next(), if !handshakes.is_empty() => {
                            result.unwrap()
                        }
                    };
                    let (tunnel, secure) = match result {
                        Ok(Ok(value)) => value,
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "failed to accept secure tunnel, dropping connection");
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "secure tunnel handshake task failed");
                            continue;
                        }
                    };
                    let info = tunnel.info().unwrap();
                    let client_url: url::Url = info.remote_addr.unwrap().into();
                    let location = Self::lookup_location(&client_url, geoip_db.clone());
                    tracing::info!(
                        "New session from {:?}, secure: {}, location: {:?}",
                        client_url,
                        secure,
                        location
                    );
                    let mut session = Session::new(
                        storage.clone(),
                        client_url.clone(),
                        location,
                        heartbeat_policy,
                        feature_flags.clone(),
                        webhook_config.clone(),
                        next_session_epoch.fetch_add(1, Ordering::Relaxed) + 1,
                    );
                    session.serve(tunnel).await;
                    let session = Arc::new(session);
                    sessions.insert(client_url, session.clone());
                    session.mark_route_ready();
                }
            }
        });

        Ok(local_url)
    }

    pub fn is_running(&self) -> bool {
        self.listeners_cnt.load(Ordering::Relaxed) > 0
    }

    pub async fn list_sessions(&self) -> Vec<StorageToken> {
        self.storage.list_clients()
    }

    pub async fn list_sessions_by_user_id(&self, user_id: UserIdInDb) -> Vec<StorageToken> {
        self.storage.list_user_client_tokens(user_id)
    }

    pub async fn list_all_sessions(&self) -> Vec<StorageToken> {
        self.storage.list_all_clients()
    }

    pub fn get_session_by_machine_id(
        &self,
        user_id: UserIdInDb,
        machine_id: &uuid::Uuid,
    ) -> Option<Arc<Session>> {
        let c_url = self
            .storage
            .get_client_url_by_machine_id(user_id, machine_id)?;
        self.client_sessions
            .get(&c_url)
            .and_then(|item| item.is_running().then(|| item.value().clone()))
    }

    pub async fn disconnect_session_by_machine_id(
        &self,
        user_id: UserIdInDb,
        machine_id: &uuid::Uuid,
    ) -> bool {
        let Some(client_url) = self
            .storage
            .get_client_url_by_machine_id_with_auth(user_id, machine_id, false)
        else {
            return false;
        };
        let Some((_, session)) = self.client_sessions.remove(&client_url) else {
            return false;
        };
        session.stop().await;
        true
    }

    pub async fn list_machine_by_user_id(&self, user_id: UserIdInDb) -> Vec<url::Url> {
        self.storage.list_user_clients(user_id)
    }

    pub async fn reconcile_managed_network_configs(
        &self,
        user_id: UserIdInDb,
        machine_id: uuid::Uuid,
        desired_configs: Vec<ManagedNetworkConfig>,
        config_revision: Option<String>,
        expected_config_revision: Option<String>,
    ) -> anyhow::Result<()> {
        let expected_config_revision = match expected_config_revision.as_deref().map(str::trim) {
            None => managed_config::ExpectedConfigRevision::Any,
            Some("") => managed_config::ExpectedConfigRevision::Exact(None),
            Some(revision) => managed_config::ExpectedConfigRevision::Exact(Some(revision)),
        };
        let status = managed_config::reconcile_web_source_configs(
            &self.storage,
            user_id,
            machine_id,
            desired_configs,
            config_revision.as_deref(),
            expected_config_revision,
        )
        .await?;
        if matches!(
            status,
            managed_config::ManagedConfigApplyStatus::Applied { .. }
        ) && self.storage.record_full_managed_config_change(
            user_id,
            machine_id,
            config_revision.as_deref(),
        ) && let Some(session) = self.get_session_by_machine_id(user_id, &machine_id)
        {
            session
                .notify_managed_runtime_state_changed(
                    user_id,
                    machine_id,
                    config_revision.as_deref(),
                )
                .await;
        }
        Ok(())
    }

    pub async fn patch_managed_network_configs(
        &self,
        user_id: UserIdInDb,
        machine_id: uuid::Uuid,
        upserts: Vec<ManagedNetworkConfig>,
        delete_instance_ids: Vec<uuid::Uuid>,
        config_revision: String,
        expected_config_revision: String,
    ) -> anyhow::Result<()> {
        let config_revision = config_revision.trim().to_string();
        let expected_config_revision = expected_config_revision.trim().to_string();
        let mut dirty_instance_ids: HashSet<_> = upserts
            .iter()
            .map(|config| config.instance_id.clone())
            .collect();
        let status = managed_config::patch_web_source_configs(
            &self.storage,
            user_id,
            machine_id,
            upserts,
            delete_instance_ids,
            &config_revision,
            &expected_config_revision,
        )
        .await?;
        if let managed_config::ManagedConfigApplyStatus::Applied {
            deleted_web_instance_ids,
        } = status
        {
            dirty_instance_ids.extend(
                deleted_web_instance_ids
                    .into_iter()
                    .map(|instance_id| instance_id.to_string()),
            );
            let changed = self.storage.record_patch_managed_config_change(
                user_id,
                machine_id,
                ManagedConfigPersistedChange {
                    expected_revision: expected_config_revision,
                    target_revision: config_revision.clone(),
                    dirty_instance_ids,
                },
            );
            if changed && let Some(session) = self.get_session_by_machine_id(user_id, &machine_id) {
                session
                    .notify_managed_runtime_state_changed(
                        user_id,
                        machine_id,
                        Some(&config_revision),
                    )
                    .await;
            }
        }
        Ok(())
    }

    pub async fn invalidate_applied_config_revision(
        &self,
        user_id: UserIdInDb,
        machine_id: uuid::Uuid,
    ) {
        if self
            .storage
            .invalidate_managed_runtime_state(user_id, machine_id)
            && let Some(session) = self.get_session_by_machine_id(user_id, &machine_id)
        {
            session
                .notify_managed_runtime_state_changed(user_id, machine_id, None)
                .await;
        }
    }

    pub async fn get_heartbeat_requests(&self, client_url: &url::Url) -> Option<HeartbeatRequest> {
        let s = self.client_sessions.get(client_url)?.clone();
        s.data().read().await.req()
    }

    pub async fn get_machine_location(&self, client_url: &url::Url) -> Option<Location> {
        let s = self.client_sessions.get(client_url)?.clone();
        s.data().read().await.location().cloned()
    }

    fn db(&self) -> &Db {
        self.storage.db()
    }

    fn lookup_location(
        client_url: &url::Url,
        geoip_db: Arc<Option<maxminddb::Reader<Vec<u8>>>>,
    ) -> Option<Location> {
        let host = client_url.host_str()?;
        let ip: std::net::IpAddr = if let Ok(ip) = host.parse() {
            ip
        } else {
            tracing::debug!("Failed to parse host as IP address: {}", host);
            return None;
        };

        // Skip lookup for private/special IPs
        let is_private = match ip {
            std::net::IpAddr::V4(ipv4) => {
                ipv4.is_private() || ipv4.is_loopback() || ipv4.is_unspecified()
            }
            std::net::IpAddr::V6(ipv6) => ipv6.is_loopback() || ipv6.is_unspecified(),
        };

        if is_private {
            tracing::debug!("Skipping GeoIP lookup for special IP: {}", ip);
            let location = Location {
                country: "本地网络".to_string(),
                city: None,
                region: None,
            };
            return Some(location);
        }

        let location = if let Some(db) = &*geoip_db {
            match db
                .lookup(ip)
                .and_then(|result| result.decode::<geoip2::City>())
            {
                Ok(Some(city)) => {
                    let country = city
                        .country
                        .names
                        .simplified_chinese
                        .or(city.country.names.english)
                        .unwrap_or("海外")
                        .to_string();
                    let city_name = city
                        .city
                        .names
                        .simplified_chinese
                        .or(city.city.names.english)
                        .map(str::to_string);
                    let region = (!city.subdivisions.is_empty()).then(|| {
                        city.subdivisions
                            .iter()
                            .filter_map(|subdivision| {
                                subdivision
                                    .names
                                    .simplified_chinese
                                    .or(subdivision.names.english)
                            })
                            .collect::<Vec<_>>()
                            .join(",")
                    });

                    Location {
                        country,
                        city: city_name,
                        region,
                    }
                }
                Ok(None) => Location {
                    country: "海外".to_string(),
                    city: None,
                    region: None,
                },
                Err(err) => {
                    tracing::debug!("GeoIP lookup failed for {}: {}", ip, err);
                    Location {
                        country: "海外".to_string(),
                        city: None,
                        region: None,
                    }
                }
            }
        } else {
            tracing::debug!(
                "GeoIP database not available, using default location for {}",
                ip
            );
            Location {
                country: "海外".to_string(),
                city: None,
                region: None,
            }
        };

        Some(location)
    }
}

#[async_trait::async_trait]
impl
    RemoteClientManager<
        (UserIdInDb, uuid::Uuid),
        user_running_network_configs::Model,
        sea_orm::DbErr,
    > for ClientManager
{
    fn get_rpc_client(
        &self,
        (user_id, machine_id): (UserIdInDb, uuid::Uuid),
    ) -> Option<Box<dyn WebClientService<Controller = BaseController> + Send>> {
        let s = self.get_session_by_machine_id(user_id, &machine_id)?;
        Some(s.scoped_rpc_client())
    }

    fn get_config_rpc_client(
        &self,
        (user_id, machine_id): (UserIdInDb, uuid::Uuid),
    ) -> Option<Box<dyn ConfigRpc<Controller = BaseController> + Send>> {
        let session = self.get_session_by_machine_id(user_id, &machine_id)?;
        Some(session.scoped_config_client())
    }

    fn get_storage(
        &self,
    ) -> &impl remote_client::Storage<
        (UserIdInDb, uuid::Uuid),
        user_running_network_configs::Model,
        sea_orm::DbErr,
    > {
        self.storage.db()
    }

    async fn handle_get_network_config_with_source(
        &self,
        identify @ (user_id, machine_id): (UserIdInDb, uuid::Uuid),
        inst_id: uuid::Uuid,
    ) -> Result<(NetworkConfig, ConfigSource), RemoteClientError<sea_orm::DbErr>> {
        if let Some(session) = self.get_session_by_machine_id(user_id, &machine_id)
            && let Ok(response) = session
                .scoped_rpc_client()
                .get_network_instance_config(
                    BaseController::default(),
                    GetNetworkInstanceConfigRequest {
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await
            && let Some(mut config) = response.config
        {
            let source = config_source_from_rpc(response.source);
            let heartbeat = session.get_heartbeat_req().await.unwrap_or_default();
            let retain_saved_dns = heartbeat.support_dns_config_patch != Some(true);
            let retain_comments = !heartbeat.support_port_forward_comments;
            let saved = if retain_saved_dns || retain_comments || source.is_none() {
                self.storage
                    .db()
                    .get_network_config(identify, &inst_id.to_string())
                    .await
                    .map_err(RemoteClientError::PersistentError)?
            } else {
                None
            };
            if (retain_saved_dns || retain_comments)
                && let Some(saved) = &saved
            {
                let mut saved = saved
                    .get_network_config()
                    .map_err(RemoteClientError::PersistentError)?;
                if retain_saved_dns {
                    config.dns = saved.dns;
                }
                if retain_comments {
                    for rule in &mut config.port_forwards {
                        let Some((bind, dst)) = rule.socket_addrs() else {
                            continue;
                        };
                        if let Some(index) = saved.port_forwards.iter().position(|candidate| {
                            candidate.proto.eq_ignore_ascii_case(&rule.proto)
                                && candidate.bind_port == rule.bind_port
                                && candidate.dst_port == rule.dst_port
                                && candidate.socket_addrs().is_some_and(
                                    |(saved_bind, saved_dst)| {
                                        saved_bind.ip() == bind.ip() && saved_dst.ip() == dst.ip()
                                    },
                                )
                        }) {
                            let matched = saved.port_forwards.remove(index);
                            rule.bind_ip = matched.bind_ip;
                            rule.dst_ip = matched.dst_ip;
                            rule.comment = matched.comment;
                        }
                    }
                }
            }
            let source = source.unwrap_or_else(|| {
                saved
                    .map(|config| config.get_runtime_network_config_source())
                    .unwrap_or(ConfigSource::User)
            });
            return Ok((config, source));
        }
        let saved = self
            .storage
            .db()
            .get_network_config(identify, &inst_id.to_string())
            .await
            .map_err(RemoteClientError::PersistentError)?
            .ok_or_else(|| {
                RemoteClientError::NotFound(format!("No such network instance: {inst_id}"))
            })?;
        Ok((
            saved
                .get_network_config()
                .map_err(RemoteClientError::PersistentError)?,
            saved.get_runtime_network_config_source(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashSet, VecDeque},
        future::Future,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{Json, Router, extract::State, routing::post};
    use easytier::{
        common::{
            MachineIdOptions,
            config::{
                ConfigFileControl, ConfigFilePermission, ConfigLoader as _, ConfigSource,
                NetworkConfigExt,
            },
        },
        instance::factory::{
            NativeInstanceManager, native_compact_instance_manager_with_runtime,
            native_instance_manager,
        },
        proto::{
            api::manage::{NetworkConfig, NetworkingMethod, PortForwardConfig},
            common::CompressionAlgoPb,
            rpc::standalone::{runtime_udp_tunnel_dialer, runtime_udp_tunnel_listener},
        },
        web_client::{WebClient, WebClientHooks, run_web_client},
    };
    use easytier_core::management::remote_client::{
        RemoteClientManager as _, Storage as RemoteStorage,
    };
    use serde_json::json;
    use sqlx::Executor;

    use crate::{
        FeatureFlags,
        client_manager::{ClientManager, HeartbeatPolicy, session::Session, storage::StorageToken},
        db::Db,
        webhook::ManagedNetworkConfig,
    };

    const MANAGED_CONFIG_TOKEN: &str = "managed-config-token";

    #[test]
    fn heartbeat_policy_validates_server_configuration() {
        let policy = HeartbeatPolicy::from_millis(3_500, 15_000).unwrap();
        let response = policy.response();
        assert_eq!(response.heartbeat_interval_ms, Some(3_500));
        assert_eq!(response.heartbeat_timeout_ms, Some(15_000));
        assert_eq!(policy.session_rx_timeout(), Duration::from_secs(30));

        let legacy_default = HeartbeatPolicy::from_millis(0, 15_000).unwrap();
        assert_eq!(legacy_default.response().heartbeat_interval_ms, Some(3_500));

        let slow = HeartbeatPolicy::from_millis(60_000, 65_000).unwrap();
        assert_eq!(slow.session_rx_timeout(), Duration::from_secs(70));
        assert_eq!(slow.legacy_response_delay(), Duration::from_millis(3_500));

        assert!(HeartbeatPolicy::from_millis(999, 15_000).is_err());
        assert!(HeartbeatPolicy::from_millis(60_001, 120_000).is_err());
        assert!(HeartbeatPolicy::from_millis(3_500, 4_999).is_err());
        assert!(HeartbeatPolicy::from_millis(60_000, 64_999).is_err());
        assert!(HeartbeatPolicy::from_millis(3_500, 120_001).is_err());
    }

    async fn wait_for_condition<F, Fut>(mut condition: F, timeout: Duration)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        while !condition().await {
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition timed out"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[derive(Debug, Clone)]
    struct TestWebhookState {
        validate_responses: Arc<tokio::sync::Mutex<VecDeque<bool>>>,
        config_revision: Arc<tokio::sync::RwLock<String>>,
        validate_count: Arc<AtomicUsize>,
        block_second_validate: Arc<AtomicBool>,
        allow_second_validate: Arc<AtomicBool>,
        connected_count: Arc<AtomicUsize>,
        block_connected: Arc<AtomicBool>,
        allow_connected: Arc<AtomicBool>,
    }

    impl TestWebhookState {
        fn new(validate_responses: impl IntoIterator<Item = bool>) -> Self {
            Self {
                validate_responses: Arc::new(tokio::sync::Mutex::new(
                    validate_responses.into_iter().collect(),
                )),
                config_revision: Arc::new(tokio::sync::RwLock::new("rev-initial".to_owned())),
                validate_count: Arc::new(AtomicUsize::new(0)),
                block_second_validate: Arc::new(AtomicBool::new(false)),
                allow_second_validate: Arc::new(AtomicBool::new(true)),
                connected_count: Arc::new(AtomicUsize::new(0)),
                block_connected: Arc::new(AtomicBool::new(false)),
                allow_connected: Arc::new(AtomicBool::new(true)),
            }
        }

        fn with_blocked_second_validate(
            validate_responses: impl IntoIterator<Item = bool>,
        ) -> Self {
            let state = Self::new(validate_responses);
            state.block_second_validate.store(true, Ordering::Release);
            state.allow_second_validate.store(false, Ordering::Release);
            state
        }

        fn with_blocked_connected(validate_responses: impl IntoIterator<Item = bool>) -> Self {
            let state = Self::new(validate_responses);
            state.block_connected.store(true, Ordering::Release);
            state.allow_connected.store(false, Ordering::Release);
            state
        }

        fn allow_second_validate(&self) {
            self.allow_second_validate.store(true, Ordering::Release);
        }

        fn validate_count(&self) -> usize {
            self.validate_count.load(Ordering::Acquire)
        }

        fn allow_connected(&self) {
            self.allow_connected.store(true, Ordering::Release);
        }

        fn connected_count(&self) -> usize {
            self.connected_count.load(Ordering::Acquire)
        }
    }

    async fn validate_token_handler(
        State(state): State<TestWebhookState>,
    ) -> Json<serde_json::Value> {
        let count = state.validate_count.fetch_add(1, Ordering::AcqRel) + 1;
        if count == 2 && state.block_second_validate.load(Ordering::Acquire) {
            while !state.allow_second_validate.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        let valid = state
            .validate_responses
            .lock()
            .await
            .pop_front()
            .unwrap_or(true);
        if !valid {
            return Json(json!({ "valid": false }));
        }

        Json(json!({
            "valid": true,
            "binding_version": 1,
            "config_revision": state.config_revision.read().await.clone()
        }))
    }

    async fn webhook_ack_handler() -> Json<serde_json::Value> {
        Json(json!({}))
    }

    async fn node_connected_handler(
        State(state): State<TestWebhookState>,
    ) -> Json<serde_json::Value> {
        state.connected_count.fetch_add(1, Ordering::AcqRel);
        while state.block_connected.load(Ordering::Acquire)
            && !state.allow_connected.load(Ordering::Acquire)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Json(json!({}))
    }

    async fn test_webhook_config() -> (
        crate::webhook::SharedWebhookConfig,
        tokio::task::JoinHandle<()>,
        TestWebhookState,
    ) {
        let state = TestWebhookState::new([true]);
        test_webhook_config_with_state(state).await
    }

    async fn test_webhook_config_with_state(
        state: TestWebhookState,
    ) -> (
        crate::webhook::SharedWebhookConfig,
        tokio::task::JoinHandle<()>,
        TestWebhookState,
    ) {
        let app = Router::new()
            .route("/validate-token", post(validate_token_handler))
            .route("/webhook/node-connected", post(node_connected_handler))
            .route("/webhook/node-disconnected", post(webhook_ack_handler))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (
            Arc::new(crate::webhook::WebhookConfig::new(
                Some(format!("http://{addr}")),
                None,
                None,
                None,
                None,
            )),
            server,
            state,
        )
    }

    async fn add_random_udp_listener(mgr: &mut ClientManager) -> std::net::SocketAddr {
        let local_url = "udp://127.0.0.1:0".parse().unwrap();
        let listener = runtime_udp_tunnel_listener(local_url, "127.0.0.1:0".parse().unwrap());
        let local_url = mgr.add_listener(listener).await.unwrap();
        local_url
            .socket_addrs(|| None)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
    }

    #[tokio::test]
    async fn connected_webhook_observes_a_routable_current_session() {
        let webhook_state = TestWebhookState::with_blocked_connected([true]);
        let (webhook_config, webhook_server, webhook_state) =
            test_webhook_config_with_state(webhook_state).await;
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::from_millis(0, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            webhook_config,
        );
        let config_server_addr = add_random_udp_listener(&mut mgr).await;
        let machine_id = uuid::Uuid::new_v4();
        let _client = start_web_client_for_test(
            config_server_addr,
            machine_id,
            Arc::new(native_instance_manager()),
        )
        .await;

        wait_for_condition(
            || async { webhook_state.connected_count() == 1 },
            Duration::from_secs(12),
        )
        .await;
        let user_id = wait_for_validated_user(&mgr, machine_id).await;
        let session = mgr
            .get_session_by_machine_id(user_id, &machine_id)
            .expect("connected target must already resolve to a session");
        assert!(session.is_running());

        webhook_state.allow_connected();
        webhook_server.abort();
    }

    #[tokio::test]
    async fn non_running_session_is_not_routable_by_machine_id() {
        let db = Db::memory_db().await;
        let mgr = ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let user_id = db.auto_create_user("token").await.unwrap().id;
        let machine_id = uuid::Uuid::new_v4();
        let client_url = url::Url::parse("udp://127.0.0.1:22020").unwrap();
        mgr.storage.update_client(
            StorageToken {
                token: "token".to_string(),
                client_url: client_url.clone(),
                machine_id,
                user_id,
            },
            1,
            true,
        );
        let session = Arc::new(Session::new(
            mgr.storage.weak_ref(),
            client_url.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
            1,
        ));
        assert!(!session.is_running());
        mgr.client_sessions.insert(client_url, session);

        assert!(
            mgr.get_session_by_machine_id(user_id, &machine_id)
                .is_none()
        );
    }

    async fn wait_for_validated_user(mgr: &ClientManager, machine_id: uuid::Uuid) -> i32 {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if let Some(token) = mgr.list_sessions().await.into_iter().find(|token| {
                    token.token == MANAGED_CONFIG_TOKEN && token.machine_id == machine_id
                }) {
                    break token.user_id;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap()
    }

    async fn wait_for_validate_count(state: &TestWebhookState, target: usize) {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if state.validate_count() >= target {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }

    async fn wait_for_session_urls(mgr: &ClientManager) -> Vec<url::Url> {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let urls = mgr
                    .client_sessions
                    .iter()
                    .map(|entry| entry.key().clone())
                    .collect::<Vec<_>>();
                if !urls.is_empty() {
                    break urls;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap()
    }

    fn managed_config(
        instance_id: uuid::Uuid,
        network_config: serde_json::Value,
    ) -> ManagedNetworkConfig {
        ManagedNetworkConfig {
            instance_id: instance_id.to_string(),
            network_config,
        }
    }

    async fn wait_for_runtime_config(
        manager: &NativeInstanceManager,
        inst_id: uuid::Uuid,
        predicate: impl Fn(&NetworkConfig) -> bool,
    ) -> NetworkConfig {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if let Some(config) = manager
                    .config(inst_id)
                    .and_then(|config| NetworkConfig::new_from_config(&config).ok())
                    .filter(|config| predicate(config))
                {
                    break config;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap()
    }

    async fn wait_for_applied_revision(
        manager: &ClientManager,
        user_id: i32,
        machine_id: uuid::Uuid,
        revision: &str,
    ) {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let applied = manager
                    .get_session_by_machine_id(user_id, &machine_id)
                    .map(|session| async move { session.applied_config_revision().await });
                if let Some(applied) = applied
                    && applied.await.as_deref() == Some(revision)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    }

    async fn start_web_client_for_test(
        config_server_addr: std::net::SocketAddr,
        machine_id: uuid::Uuid,
        manager: Arc<NativeInstanceManager>,
    ) -> WebClient {
        start_web_client_with_hooks(config_server_addr, machine_id, manager, None).await
    }

    async fn start_web_client_with_hooks(
        config_server_addr: std::net::SocketAddr,
        machine_id: uuid::Uuid,
        manager: Arc<NativeInstanceManager>,
        hooks: Option<Arc<dyn WebClientHooks>>,
    ) -> WebClient {
        run_web_client(
            &format!("udp://{config_server_addr}/{MANAGED_CONFIG_TOKEN}"),
            MachineIdOptions {
                explicit_machine_id: Some(machine_id.to_string()),
                state_dir: None,
            },
            Some("managed-config-core".to_string()),
            false,
            manager,
            hooks,
        )
        .await
        .unwrap()
    }

    async fn clear_managed_config_db(
        mgr: &ClientManager,
        user_id: i32,
        machine_id: uuid::Uuid,
        instance_id: uuid::Uuid,
    ) {
        mgr.db()
            .delete_web_network_configs((user_id, machine_id), &[instance_id])
            .await
            .unwrap();
        sqlx::query("DELETE FROM managed_config_revisions WHERE user_id = ? AND device_id = ?")
            .bind(user_id)
            .bind(machine_id.to_string())
            .execute(&mgr.db().inner())
            .await
            .unwrap();
    }

    fn assert_updated_runtime_config(updated: &NetworkConfig, instance_id: uuid::Uuid) {
        assert_eq!(
            updated.instance_id.as_deref(),
            Some(instance_id.to_string().as_str())
        );
        assert_eq!(updated.dhcp, Some(false));
        assert_eq!(updated.virtual_ipv4.as_deref(), Some("10.88.0.7"));
        assert_eq!(updated.network_length, Some(24));
        assert_eq!(updated.hostname.as_deref(), Some("managed-updated-host"));
        assert_eq!(updated.network_name.as_deref(), Some("managed-updated"));
        assert_eq!(updated.network_secret.as_deref(), Some("secret-updated"));
        assert_eq!(
            updated.networking_method,
            Some(NetworkingMethod::Manual as i32)
        );
        assert_eq!(updated.peer_urls, vec!["tcp://127.0.0.1:11010".to_string()]);
        assert_eq!(
            updated.proxy_cidrs,
            vec![
                "10.44.0.0/24".to_string(),
                "10.45.0.0/24->10.46.0.0/24".to_string()
            ]
        );
        assert_eq!(updated.no_tun, Some(true));
        assert_eq!(updated.disable_ipv6, Some(true));
        assert_eq!(updated.enable_kcp_proxy, Some(true));
        assert_eq!(updated.disable_kcp_input, Some(true));
        assert_eq!(updated.enable_quic_proxy, Some(true));
        assert_eq!(updated.disable_quic_input, Some(true));
        assert_eq!(updated.disable_p2p, Some(true));
        assert_eq!(updated.p2p_only, Some(true));
        assert_eq!(updated.lazy_p2p, Some(true));
        assert_eq!(updated.relay_all_peer_rpc, Some(true));
        assert_eq!(updated.need_p2p, Some(true));
        assert_eq!(updated.multi_thread, Some(false));
        assert_eq!(updated.proxy_forward_by_system, Some(true));
        assert_eq!(updated.disable_encryption, Some(true));
        assert_eq!(updated.enable_relay_network_whitelist, Some(true));
        assert_eq!(
            updated.relay_network_whitelist,
            vec!["10.44.0.0/24".to_string(), "10.45.0.0/24".to_string()]
        );
        assert_eq!(updated.enable_manual_routes, Some(true));
        assert_eq!(
            updated.routes,
            vec!["10.60.0.0/16".to_string(), "10.61.0.0/16".to_string()]
        );
        assert_eq!(updated.port_forwards[0].bind_ip, "127.0.0.1");
        assert_eq!(updated.port_forwards[0].bind_port, 0);
        assert_eq!(updated.port_forwards[0].dst_ip, "10.88.0.8");
        assert_eq!(updated.port_forwards[0].dst_port, 80);
        assert_eq!(updated.port_forwards[0].proto, "tcp");
        assert_eq!(updated.disable_udp_hole_punching, Some(true));
        assert_eq!(updated.disable_tcp_hole_punching, Some(true));
        assert_eq!(updated.disable_sym_hole_punching, Some(true));
        assert_eq!(updated.disable_upnp, Some(true));
        assert_eq!(updated.disable_relay_data, Some(true));
        assert_eq!(updated.enable_magic_dns, Some(true));
        assert_eq!(updated.enable_private_mode, Some(true));
        assert_eq!(updated.mtu, Some(1360));
        assert_eq!(
            updated.data_compress_algo,
            Some(CompressionAlgoPb::Zstd as i32)
        );
        assert_eq!(updated.encryption_algorithm.as_deref(), Some("xor"));
        assert_eq!(updated.instance_recv_bps_limit, Some(123456));
        assert_eq!(updated.enable_udp_broadcast_relay, Some(true));
        assert_eq!(updated.socket_mark, Some(0));
    }

    fn initial_managed_network_config(inst_id: uuid::Uuid) -> serde_json::Value {
        json!({
            "instance_id": inst_id.to_string(),
            "dhcp": true,
            "network_name": "managed-initial",
            "network_secret": "secret-initial",
            "networking_method": "Standalone",
            "no_tun": true,
            "disable_ipv6": true,
            "enable_kcp_proxy": false,
            "disable_kcp_input": false,
            "relay_all_peer_rpc": false,
            "multi_thread": false,
            "disable_relay_data": false,
            "mtu": 1380
        })
    }

    fn updated_managed_network_config(inst_id: uuid::Uuid) -> serde_json::Value {
        serde_json::to_value(NetworkConfig {
            instance_id: Some(inst_id.to_string()),
            dhcp: Some(false),
            virtual_ipv4: Some("10.88.0.7".to_string()),
            network_length: Some(24),
            hostname: Some("managed-updated-host".to_string()),
            network_name: Some("managed-updated".to_string()),
            network_secret: Some("secret-updated".to_string()),
            networking_method: Some(NetworkingMethod::Manual as i32),
            peer_urls: vec!["tcp://127.0.0.1:11010".to_string()],
            proxy_cidrs: vec![
                "10.44.0.0/24".to_string(),
                "10.45.0.0/24->10.46.0.0/24".to_string(),
            ],
            no_tun: Some(true),
            disable_ipv6: Some(true),
            enable_kcp_proxy: Some(true),
            disable_kcp_input: Some(true),
            enable_quic_proxy: Some(true),
            disable_quic_input: Some(true),
            disable_p2p: Some(true),
            p2p_only: Some(true),
            lazy_p2p: Some(true),
            relay_all_peer_rpc: Some(true),
            need_p2p: Some(true),
            multi_thread: Some(false),
            proxy_forward_by_system: Some(true),
            disable_encryption: Some(true),
            enable_relay_network_whitelist: Some(true),
            relay_network_whitelist: vec!["10.44.0.0/24".to_string(), "10.45.0.0/24".to_string()],
            enable_manual_routes: Some(true),
            routes: vec!["10.60.0.0/16".to_string(), "10.61.0.0/16".to_string()],
            port_forwards: vec![PortForwardConfig {
                comment: None,
                bind_ip: "127.0.0.1".to_string(),
                bind_port: 0,
                dst_ip: "10.88.0.8".to_string(),
                dst_port: 80,
                proto: "tcp".to_string(),
            }],
            disable_udp_hole_punching: Some(true),
            disable_tcp_hole_punching: Some(true),
            disable_sym_hole_punching: Some(true),
            disable_upnp: Some(true),
            disable_relay_data: Some(true),
            enable_magic_dns: Some(true),
            enable_private_mode: Some(true),
            mtu: Some(1360),
            data_compress_algo: Some(CompressionAlgoPb::Zstd as i32),
            encryption_algorithm: Some("xor".to_string()),
            instance_recv_bps_limit: Some(123456),
            enable_udp_broadcast_relay: Some(true),
            socket_mark: Some(0),
            ..Default::default()
        })
        .unwrap()
    }

    fn redelivered_managed_network_config(inst_id: uuid::Uuid) -> serde_json::Value {
        serde_json::to_value(NetworkConfig {
            instance_id: Some(inst_id.to_string()),
            dhcp: Some(false),
            virtual_ipv4: Some("10.88.0.7".to_string()),
            network_length: Some(24),
            hostname: Some("managed-redelivered-host".to_string()),
            network_name: Some("managed-redelivered".to_string()),
            network_secret: Some("secret-updated".to_string()),
            networking_method: Some(NetworkingMethod::Manual as i32),
            peer_urls: vec!["tcp://127.0.0.1:11010".to_string()],
            proxy_cidrs: vec![
                "10.44.0.0/24".to_string(),
                "10.45.0.0/24->10.46.0.0/24".to_string(),
            ],
            no_tun: Some(true),
            disable_ipv6: Some(true),
            enable_kcp_proxy: Some(true),
            disable_kcp_input: Some(true),
            relay_all_peer_rpc: Some(true),
            need_p2p: Some(true),
            multi_thread: Some(false),
            enable_private_mode: Some(true),
            mtu: Some(1360),
            data_compress_algo: Some(CompressionAlgoPb::Zstd as i32),
            encryption_algorithm: Some("xor".to_string()),
            instance_recv_bps_limit: Some(654321),
            ..Default::default()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn test_client() {
        let listener = runtime_udp_tunnel_listener(
            "udp://127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        );
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::from_millis(0, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let listener_url = mgr.add_listener(listener).await.unwrap();

        mgr.db()
            .inner()
            .execute("INSERT INTO users (username, password) VALUES ('test', 'test')")
            .await
            .unwrap();

        let connector = runtime_udp_tunnel_dialer(listener_url);
        let _c = WebClient::new(
            connector,
            "test",
            uuid::Uuid::new_v4(),
            "test",
            false,
            Arc::new(native_instance_manager()),
            None,
        );

        wait_for_condition(
            || async { !mgr.client_sessions.is_empty() },
            Duration::from_secs(12),
        )
        .await;

        let req = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let sessions = mgr
                    .client_sessions
                    .iter()
                    .map(|item| item.value().clone())
                    .collect::<Vec<_>>();
                if sessions.is_empty() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                let mut found_req = None;
                for session in sessions {
                    if let Some(req) = session.data().read().await.req() {
                        found_req = Some(req);
                        break;
                    }
                }
                if let Some(req) = found_req {
                    break req;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        println!("{:?}", req);
        println!("{:?}", mgr);
    }

    #[tokio::test]
    async fn edit_readback_preserves_saved_dns_and_port_forward_comments_on_legacy_cores() {
        use easytier::proto::{
            api::manage::{
                DeleteNetworkInstanceRequest, GetNetworkInstanceConfigRequest,
                GetNetworkInstanceConfigResponse, ListNetworkInstanceMetaResponse,
                ListNetworkInstanceResponse, RunNetworkInstanceRequest, RunNetworkInstanceResponse,
                ValidateConfigRequest, ValidateConfigResponse, WebClientServiceDescriptor,
                WebClientServiceMethodDescriptor,
            },
            rpc::bidirect::BidirectRpcManager,
            rpc_types::handler::Handler,
            web::{HeartbeatRequest, WebServerServiceClientFactory},
        };
        use prost::Message as _;

        #[derive(Default)]
        struct Requests {
            runs: Vec<RunNetworkInstanceRequest>,
            validations: Vec<ValidateConfigRequest>,
            deletes: Vec<DeleteNetworkInstanceRequest>,
            runtime_config: Option<NetworkConfig>,
        }
        #[derive(Clone)]
        struct Recorder {
            instance_id: uuid::Uuid,
            requests: Arc<std::sync::Mutex<Requests>>,
        }
        #[async_trait::async_trait]
        impl Handler for Recorder {
            type Descriptor = WebClientServiceDescriptor;
            type Controller = super::BaseController;

            async fn call(
                &self,
                _: Self::Controller,
                method: WebClientServiceMethodDescriptor,
                input: prost::bytes::Bytes,
            ) -> easytier::proto::rpc_types::error::Result<prost::bytes::Bytes> {
                let mut requests = self.requests.lock().unwrap();
                let response = match method {
                    WebClientServiceMethodDescriptor::RunNetworkInstance => {
                        let request = RunNetworkInstanceRequest::decode(input)?;
                        requests.runtime_config = request.config.clone();
                        requests.runs.push(request);
                        RunNetworkInstanceResponse {
                            inst_id: Some(self.instance_id.into()),
                        }
                        .encode_to_vec()
                    }
                    WebClientServiceMethodDescriptor::ValidateConfig => {
                        requests
                            .validations
                            .push(ValidateConfigRequest::decode(input)?);
                        ValidateConfigResponse::default().encode_to_vec()
                    }
                    WebClientServiceMethodDescriptor::GetNetworkInstanceConfig => {
                        let request = GetNetworkInstanceConfigRequest::decode(input)?;
                        assert_eq!(
                            request.inst_id.map(uuid::Uuid::from),
                            Some(self.instance_id)
                        );
                        GetNetworkInstanceConfigResponse {
                            config: requests.runtime_config.clone(),
                            source: easytier::proto::api::manage::ConfigSource::User as i32,
                        }
                        .encode_to_vec()
                    }
                    WebClientServiceMethodDescriptor::DeleteNetworkInstance => {
                        requests
                            .deletes
                            .push(DeleteNetworkInstanceRequest::decode(input)?);
                        requests.runtime_config = None;
                        easytier::proto::api::manage::DeleteNetworkInstanceResponse::default()
                            .encode_to_vec()
                    }
                    WebClientServiceMethodDescriptor::ListNetworkInstance => {
                        ListNetworkInstanceResponse::default().encode_to_vec()
                    }
                    WebClientServiceMethodDescriptor::ListNetworkInstanceMeta => {
                        ListNetworkInstanceMetaResponse::default().encode_to_vec()
                    }
                    _ => panic!("unexpected direct runtime method: {method:?}"),
                };
                Ok(response.into())
            }
        }

        let db = Db::memory_db().await;
        let mgr = ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let user_id = db
            .auto_create_user("dns-capability-token")
            .await
            .unwrap()
            .id;
        let machine_id = uuid::Uuid::new_v4();
        let instance_id = uuid::Uuid::new_v4();
        let identify = (user_id, machine_id);
        let saved = NetworkConfig {
            instance_id: Some(instance_id.to_string()),
            hostname: Some("dns-capability-host".to_owned()),
            port_forwards: vec![PortForwardConfig {
                proto: "tcp".into(),
                bind_ip: "[::1]".into(),
                bind_port: 8000,
                dst_ip: "[fe80::2%3]".into(),
                dst_port: 80,
                comment: Some("Admin".into()),
            }],
            networking_method: Some(NetworkingMethod::Standalone as i32),
            dns: Some(easytier::proto::core_config::DnsConfigRaw {
                domain: Some("retained.test".to_owned()),
                zone: None,
            }),
            ..Default::default()
        };
        assert!(matches!(
            mgr.handle_validate_config(identify, saved.clone()).await,
            Err(super::RemoteClientError::ClientNotFound)
        ));
        assert!(matches!(
            mgr.handle_run_network_instance(identify, saved.clone(), true)
                .await,
            Err(super::RemoteClientError::ClientNotFound)
        ));

        let requests = Arc::new(std::sync::Mutex::new(Requests::default()));
        let rpc = BidirectRpcManager::new();
        rpc.rpc_server().registry().register(
            Recorder {
                instance_id,
                requests: requests.clone(),
            },
            "",
        );
        let client_url = "ring://dns-capability".parse::<url::Url>().unwrap();
        let mut session = Session::new(
            mgr.storage.weak_ref(),
            client_url.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
            1,
        );
        session.serve(rpc.run_and_create_tunnel()).await;
        let session = Arc::new(session);
        mgr.client_sessions
            .insert(client_url.clone(), session.clone());
        mgr.storage.update_client(
            StorageToken {
                token: "dns-capability-token".to_owned(),
                client_url,
                machine_id,
                user_id,
            },
            1,
            true,
        );
        mgr.handle_run_network_instance(identify, saved.clone(), true)
            .await
            .unwrap();
        {
            let mut observed = requests.lock().unwrap();
            let config = observed.runtime_config.as_mut().unwrap();
            config.dns = None;
            config.port_forwards[0].bind_ip = "::1".into();
            config.port_forwards[0].dst_ip = "fe80::2".into();
            config.port_forwards[0].comment = None;
            config.hostname = Some("observed-before-heartbeat".to_owned());
        }
        assert!(session.get_heartbeat_req().await.is_none());
        let editable = mgr
            .handle_get_network_config(identify, instance_id)
            .await
            .unwrap();
        assert_eq!(editable.dns, saved.dns);
        assert_eq!(editable.port_forwards, saved.port_forwards);
        assert_eq!(
            editable.hostname.as_deref(),
            Some("observed-before-heartbeat")
        );
        requests.lock().unwrap().runs.clear();

        let heartbeat_client = rpc
            .rpc_client()
            .scoped_client::<WebServerServiceClientFactory<super::BaseController>>(
                1,
                1,
                String::new(),
            );
        let runtime_id = uuid::Uuid::new_v4();
        for (index, supported) in [false, true, false].into_iter().enumerate() {
            heartbeat_client
                .heartbeat(
                    super::BaseController::default(),
                    HeartbeatRequest {
                        machine_id: Some(machine_id.into()),
                        inst_id: Some(runtime_id.into()),
                        user_token: "dns-capability-token".to_owned(),
                        report_time: chrono::Local::now().to_rfc3339(),
                        support_config_source: true,
                        support_heartbeat_policy: true,
                        support_manual_routes_patch: true,
                        support_dns_config_patch: Some(supported),
                        support_port_forward_comments: supported,
                        running_network_instances: vec![instance_id.into()],
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            mgr.handle_validate_config(identify, saved.clone())
                .await
                .unwrap();
            mgr.handle_run_network_instance(identify, saved.clone(), index == 2)
                .await
                .unwrap();
            {
                let mut observed = requests.lock().unwrap();
                let config = observed.runtime_config.as_mut().unwrap();
                config.port_forwards[0].bind_ip = "::1".into();
                config.port_forwards[0].dst_ip = "fe80::2".into();
                config.port_forwards[0].comment = supported.then(|| "Observed".into());
                config.dns = supported.then(|| easytier::proto::core_config::DnsConfigRaw {
                    domain: Some("observed.test".to_owned()),
                    ..Default::default()
                });
            }
            let (editable, source) = mgr
                .handle_get_network_config_with_source(identify, instance_id)
                .await
                .unwrap();
            assert_eq!(source, ConfigSource::User);
            assert_eq!(editable.hostname, saved.hostname);
            assert_eq!(
                editable.port_forwards[0].comment.as_deref(),
                Some(if supported { "Observed" } else { "Admin" })
            );
            assert_eq!(
                editable.dns.as_ref().unwrap().domain.as_deref(),
                Some(if supported {
                    "observed.test"
                } else {
                    "retained.test"
                })
            );
        }
        let editable = mgr
            .handle_get_network_config(identify, instance_id)
            .await
            .unwrap();
        assert_eq!(editable, saved);
        assert!(
            requests
                .lock()
                .unwrap()
                .runtime_config
                .as_ref()
                .unwrap()
                .dns
                .is_none()
        );
        mgr.handle_save_network_config(identify, instance_id, editable)
            .await
            .unwrap();
        mgr.handle_update_network_state(identify, instance_id, true)
            .await
            .unwrap();
        mgr.handle_update_network_state(identify, instance_id, false)
            .await
            .unwrap();

        {
            let observed = requests.lock().unwrap();
            assert_eq!(observed.validations.len(), 3);
            assert_eq!(observed.runs.len(), 4);
            for index in 0..3 {
                let target = saved.clone();
                assert_eq!(observed.validations[index].config, Some(target.clone()));
                assert_eq!(observed.runs[index].config, Some(target));
                assert!(observed.runs[index].overwrite);
                assert!(observed.runs[index].inst_id.is_none());
            }
            let restarted = &observed.runs[3];
            assert_eq!(restarted.config.as_ref().unwrap().dns, saved.dns);
            assert_eq!(
                restarted.config.as_ref().unwrap().port_forwards,
                saved.port_forwards
            );
            assert_eq!(restarted.inst_id.map(uuid::Uuid::from), Some(instance_id));
            assert!(restarted.overwrite);
            assert!(observed.runs.iter().all(|request| {
                request.source == easytier::proto::api::manage::ConfigSource::User as i32
            }));
            // Disabling keeps the configuration here, so the device is told not to forget it.
            assert_eq!(
                observed.deletes,
                vec![DeleteNetworkInstanceRequest {
                    inst_ids: vec![instance_id.into()],
                    disable_only: true,
                }]
            );
        }
        let persisted = db
            .get_network_config(identify, &instance_id.to_string())
            .await
            .unwrap()
            .unwrap();
        let persisted_config: NetworkConfig =
            serde_json::from_str(&persisted.network_config).unwrap();
        assert_eq!(persisted_config, saved);
        assert!(!persisted.disabled);
        session.stop().await;
        rpc.stop().await;
        assert_eq!(
            mgr.handle_get_network_config(identify, instance_id)
                .await
                .unwrap(),
            saved
        );
    }

    #[tokio::test]
    async fn compact_runtime_preserves_unsupported_web_config_during_hot_patch() {
        let (webhook_config, webhook_server, webhook_state) = test_webhook_config().await;
        *webhook_state.config_revision.write().await = "compact-initial".to_owned();
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::from_millis(0, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            webhook_config,
        );
        let config_server_addr = add_random_udp_listener(&mut mgr).await;

        let machine_id = uuid::Uuid::new_v4();
        let instance_id = uuid::Uuid::new_v4();
        let core_manager = Arc::new(native_compact_instance_manager_with_runtime(
            tokio::runtime::Handle::current(),
        ));
        let _client =
            start_web_client_for_test(config_server_addr, machine_id, core_manager.clone()).await;
        let user_id = wait_for_validated_user(&mgr, machine_id).await;

        let mut desired = updated_managed_network_config(instance_id);
        desired["dns"] = json!({
            "domain": "saved.test",
            "zone": [{
                "origin": "records.test",
                "records": [{"name": "info", "type": "TXT", "value": "\"first\" \"second\""}]
            }]
        });
        let mut initial = desired.clone();
        initial["port_forwards"] = json!([]);
        initial["dns"] = json!({"domain": "initial.test"});
        mgr.reconcile_managed_network_configs(
            user_id,
            machine_id,
            vec![managed_config(instance_id, initial)],
            Some("compact-initial".to_string()),
            None,
        )
        .await
        .unwrap();
        wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-updated")
                && config.port_forwards.is_empty()
        })
        .await;

        *webhook_state.config_revision.write().await = "compact-patched".to_owned();
        mgr.reconcile_managed_network_configs(
            user_id,
            machine_id,
            vec![managed_config(instance_id, desired)],
            Some("compact-patched".to_string()),
            Some("compact-initial".to_string()),
        )
        .await
        .unwrap();
        let patched = wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-updated")
                && config.port_forwards.len() == 1
        })
        .await;

        assert_updated_runtime_config(&patched, instance_id);
        assert_eq!(
            patched.dns.as_ref().unwrap().domain.as_deref(),
            Some("saved.test")
        );
        assert_eq!(
            patched
                .dns
                .as_ref()
                .unwrap()
                .zone
                .as_ref()
                .unwrap()
                .items
                .len(),
            1
        );
        wait_for_applied_revision(&mgr, user_id, machine_id, "compact-patched").await;
        assert_eq!(
            mgr.db()
                .get_managed_config_revision((user_id, machine_id))
                .await
                .unwrap()
                .as_deref(),
            Some("compact-patched")
        );
        webhook_server.abort();
    }

    #[tokio::test]
    async fn receiver_takeover_preserves_running_core_until_config_arrives() {
        for stale_config in [false, true] {
            let (old_webhook, old_server, _) = test_webhook_config().await;
            let mut old = ClientManager::new(
                Db::memory_db().await,
                None,
                HeartbeatPolicy::from_millis(1_000, 15_000).unwrap(),
                Arc::new(FeatureFlags::default()),
                old_webhook,
            );
            let old_addr = add_random_udp_listener(&mut old).await;
            let machine_id = uuid::Uuid::new_v4();
            let instance_id = uuid::Uuid::new_v4();
            let old_user = old
                .db()
                .auto_create_user(MANAGED_CONFIG_TOKEN)
                .await
                .unwrap()
                .id;
            let desired = initial_managed_network_config(instance_id);
            old.reconcile_managed_network_configs(
                old_user,
                machine_id,
                vec![managed_config(instance_id, desired.clone())],
                Some("rev-initial".to_owned()),
                None,
            )
            .await
            .unwrap();
            let core = Arc::new(native_instance_manager());
            let old_client = start_web_client_for_test(old_addr, machine_id, core.clone()).await;
            wait_for_applied_revision(&old, old_user, machine_id, "rev-initial").await;
            let original = core.instance(instance_id).unwrap();
            drop(old_client);

            let state = TestWebhookState::with_blocked_connected([true]);
            let (webhook, server, state) = test_webhook_config_with_state(state).await;
            let mut replacement = ClientManager::new(
                Db::memory_db().await,
                None,
                HeartbeatPolicy::from_millis(1_000, 15_000).unwrap(),
                Arc::new(FeatureFlags::default()),
                webhook,
            );
            let addr = add_random_udp_listener(&mut replacement).await;
            let user_id = replacement
                .db()
                .auto_create_user(MANAGED_CONFIG_TOKEN)
                .await
                .unwrap()
                .id;
            if stale_config {
                let obsolete_id = uuid::Uuid::new_v4();
                replacement
                    .reconcile_managed_network_configs(
                        user_id,
                        machine_id,
                        vec![managed_config(
                            obsolete_id,
                            initial_managed_network_config(obsolete_id),
                        )],
                        Some("outdated".to_owned()),
                        None,
                    )
                    .await
                    .unwrap();
            }
            let _client = start_web_client_for_test(addr, machine_id, core.clone()).await;
            wait_for_condition(
                || async { state.connected_count() == 1 },
                Duration::from_secs(5),
            )
            .await;
            let session = replacement
                .get_session_by_machine_id(user_id, &machine_id)
                .unwrap();

            // Authentication and real heartbeats continue while publication is
            // withheld. Neither an empty DB nor an obsolete Exact Set owns the
            // already running Core instance.
            for _ in 0..3 {
                let before = session.get_heartbeat_req().await.unwrap().report_time;
                wait_for_condition(
                    || async { session.get_heartbeat_req().await.unwrap().report_time != before },
                    Duration::from_secs(3),
                )
                .await;
                assert_eq!(core.instance_ids(), vec![instance_id]);
                assert!(Arc::ptr_eq(&original, &core.instance(instance_id).unwrap()));
                assert!(session.applied_config_revision().await.is_none());
            }

            state.allow_connected();
            // Registration must wake validation before its ten-heartbeat
            // periodic cadence, without repeatedly registering the same binding.
            wait_for_condition(
                || async { state.validate_count() == 2 },
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(state.connected_count(), 1);
            assert!(Arc::ptr_eq(&original, &core.instance(instance_id).unwrap()));

            replacement
                .reconcile_managed_network_configs(
                    user_id,
                    machine_id,
                    vec![managed_config(instance_id, desired)],
                    Some("rev-initial".to_owned()),
                    None,
                )
                .await
                .unwrap();
            wait_for_applied_revision(&replacement, user_id, machine_id, "rev-initial").await;
            assert_eq!(core.instance_ids(), vec![instance_id]);
            assert!(Arc::ptr_eq(&original, &core.instance(instance_id).unwrap()));

            // A versioned authoritative empty set still removes web-owned
            // instances and keeps the authenticated management session alive.
            *state.config_revision.write().await = "empty".to_owned();
            replacement
                .reconcile_managed_network_configs(
                    user_id,
                    machine_id,
                    Vec::new(),
                    Some("empty".to_owned()),
                    Some("rev-initial".to_owned()),
                )
                .await
                .unwrap();
            wait_for_applied_revision(&replacement, user_id, machine_id, "empty").await;
            assert!(core.instance_ids().is_empty());
            assert!(
                replacement
                    .get_session_by_machine_id(user_id, &machine_id)
                    .is_some()
            );
            server.abort();
            old_server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "1000 real management connections; run explicitly with a raised file limit"]
    async fn receiver_takeover_wave_allows_an_independent_mount() {
        use futures::StreamExt;

        let (old_webhook, old_server, _) = test_webhook_config().await;
        let mut old = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            old_webhook,
        );
        let old_addr = add_random_udp_listener(&mut old).await;
        let (webhook, server, state) = test_webhook_config().await;
        let mut replacement = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            webhook,
        );
        let addr = add_random_udp_listener(&mut replacement).await;
        // Provision the account once: password hashing is unrelated to a wave
        // of existing devices reconnecting to another receiver.
        let old_user = old
            .db()
            .auto_create_user(MANAGED_CONFIG_TOKEN)
            .await
            .unwrap()
            .id;
        let user_id = replacement
            .db()
            .auto_create_user(MANAGED_CONFIG_TOKEN)
            .await
            .unwrap()
            .id;
        let devices: Vec<_> = (0..1_000)
            .map(|_| {
                (
                    uuid::Uuid::new_v4(),
                    Arc::new(native_compact_instance_manager_with_runtime(
                        tokio::runtime::Handle::current(),
                    )),
                )
            })
            .collect();
        let old_clients: Vec<_> = futures::stream::iter(&devices)
            .map(|(machine_id, core)| async {
                old.reconcile_managed_network_configs(
                    old_user,
                    *machine_id,
                    Vec::new(),
                    Some("rev-initial".to_owned()),
                    None,
                )
                .await
                .unwrap();
                let client = start_web_client_for_test(old_addr, *machine_id, core.clone()).await;
                wait_for_applied_revision(&old, old_user, *machine_id, "rev-initial").await;
                client
            })
            .buffer_unordered(64)
            .collect()
            .await;

        let mount_machine = uuid::Uuid::new_v4();
        let mount_core = Arc::new(native_compact_instance_manager_with_runtime(
            tokio::runtime::Handle::current(),
        ));
        let _mount_client =
            start_web_client_for_test(addr, mount_machine, mount_core.clone()).await;
        wait_for_validated_user(&replacement, mount_machine).await;
        drop(old_clients);
        let started = tokio::time::Instant::now();
        let takeover = futures::stream::iter(&devices)
            .map(|(machine_id, core)| async {
                let client = start_web_client_for_test(addr, *machine_id, core.clone()).await;
                wait_for_validated_user(&replacement, *machine_id).await;
                replacement
                    .reconcile_managed_network_configs(
                        user_id,
                        *machine_id,
                        Vec::new(),
                        Some("rev-initial".to_owned()),
                        None,
                    )
                    .await
                    .unwrap();
                wait_for_applied_revision(&replacement, user_id, *machine_id, "rev-initial").await;
                client
            })
            .buffer_unordered(64)
            .collect::<Vec<_>>();
        let mount = async {
            wait_for_condition(
                || async { state.connected_count() >= 11 },
                Duration::from_secs(12),
            )
            .await;
            let started = tokio::time::Instant::now();
            let instance_id = uuid::Uuid::new_v4();
            replacement
                .reconcile_managed_network_configs(
                    user_id,
                    mount_machine,
                    vec![managed_config(
                        instance_id,
                        initial_managed_network_config(instance_id),
                    )],
                    Some("rev-initial".to_owned()),
                    None,
                )
                .await
                .unwrap();
            wait_for_applied_revision(&replacement, user_id, mount_machine, "rev-initial").await;
            assert_eq!(mount_core.instance_ids(), vec![instance_id]);
            started.elapsed()
        };
        let (clients, mount_elapsed) = tokio::join!(takeover, mount);
        assert_eq!(clients.len(), 1_000);
        assert_eq!(replacement.list_sessions().await.len(), 1_001);
        println!(
            "1000 receiver takeovers: {:?}; independent mount: {:?}; validations: {}",
            started.elapsed(),
            mount_elapsed,
            state.validate_count()
        );
        server.abort();
        old_server.abort();
    }

    #[tokio::test]
    async fn managed_web_config_revision_updates_running_core_config() {
        let (webhook_config, webhook_server, webhook_state) = test_webhook_config().await;
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::from_millis(0, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            webhook_config,
        );
        let config_server_addr = add_random_udp_listener(&mut mgr).await;

        let machine_id = uuid::Uuid::new_v4();
        let instance_id = uuid::Uuid::new_v4();
        let core_manager = Arc::new(native_instance_manager());
        let client =
            start_web_client_for_test(config_server_addr, machine_id, core_manager.clone()).await;

        let user_id = wait_for_validated_user(&mgr, machine_id).await;
        mgr.reconcile_managed_network_configs(
            user_id,
            machine_id,
            vec![managed_config(
                instance_id,
                initial_managed_network_config(instance_id),
            )],
            Some("rev-initial".to_string()),
            None,
        )
        .await
        .unwrap();

        wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-initial")
        })
        .await;
        wait_for_applied_revision(&mgr, user_id, machine_id, "rev-initial").await;

        // Runtime-only mutations do not change SQLite. Invalidate the Session
        // applied fence and verify the existing revision is fully reconciled
        // before a later targeted Patch may rely on it as a base.
        let mut drifted: NetworkConfig =
            serde_json::from_value(initial_managed_network_config(instance_id)).unwrap();
        drifted.network_name = Some("runtime-only-drift".to_string());
        mgr.handle_run_network_instance_with_source(
            (user_id, machine_id),
            drifted,
            false,
            ConfigSource::Web,
        )
        .await
        .unwrap();
        wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("runtime-only-drift")
        })
        .await;
        mgr.invalidate_applied_config_revision(user_id, machine_id)
            .await;
        wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-initial")
        })
        .await;
        wait_for_applied_revision(&mgr, user_id, machine_id, "rev-initial").await;

        // Online revision update: web-owned running config is fully overwritten
        // when non-hot-patch flags such as enable_kcp_proxy change.
        *webhook_state.config_revision.write().await = "rev-updated".to_owned();
        mgr.reconcile_managed_network_configs(
            user_id,
            machine_id,
            vec![managed_config(
                instance_id,
                updated_managed_network_config(instance_id),
            )],
            Some("rev-updated".to_string()),
            Some("rev-initial".to_string()),
        )
        .await
        .unwrap();

        let updated = wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-updated")
                && config.enable_kcp_proxy == Some(true)
                && config.port_forwards.len() == 1
        })
        .await;
        assert_updated_runtime_config(&updated, instance_id);

        assert_eq!(
            core_manager.config_source(instance_id),
            Some(easytier::common::config::ConfigSource::Web)
        );
        assert_eq!(
            mgr.db()
                .get_managed_config_revision((user_id, machine_id))
                .await
                .unwrap()
                .as_deref(),
            Some("rev-updated")
        );

        // Web DB loss path: clear web-owned config and revision, then simulate
        // the webhook re-posting the authoritative desired config. The already
        // connected session should receive the distinguishable re-delivered
        // revision without restarting.
        clear_managed_config_db(&mgr, user_id, machine_id, instance_id).await;
        assert!(
            mgr.db()
                .get_network_config((user_id, machine_id), &instance_id.to_string())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            mgr.db()
                .get_managed_config_revision((user_id, machine_id))
                .await
                .unwrap()
                .is_none()
        );

        *webhook_state.config_revision.write().await = "rev-webhook-redelivery".to_owned();
        mgr.reconcile_managed_network_configs(
            user_id,
            machine_id,
            vec![managed_config(
                instance_id,
                redelivered_managed_network_config(instance_id),
            )],
            Some("rev-webhook-redelivery".to_string()),
            None,
        )
        .await
        .unwrap();
        let redelivered = wait_for_runtime_config(&core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-redelivered")
                && config.instance_recv_bps_limit == Some(654321)
        })
        .await;
        assert_eq!(
            redelivered.instance_id.as_deref(),
            Some(instance_id.to_string().as_str())
        );
        assert_eq!(
            redelivered.hostname.as_deref(),
            Some("managed-redelivered-host")
        );
        assert_eq!(
            redelivered.network_name.as_deref(),
            Some("managed-redelivered")
        );
        assert_eq!(redelivered.enable_kcp_proxy, Some(true));
        assert_eq!(redelivered.instance_recv_bps_limit, Some(654321));
        assert_eq!(
            core_manager.config_source(instance_id),
            Some(easytier::common::config::ConfigSource::Web)
        );
        assert_eq!(
            mgr.db()
                .get_managed_config_revision((user_id, machine_id))
                .await
                .unwrap()
                .as_deref(),
            Some("rev-webhook-redelivery")
        );

        // Reconnect path: a fresh core manager has no local runtime state, so
        // the new session must replay the managed config persisted in web DB.
        drop(client);
        let reconnected_core_manager = Arc::new(native_instance_manager());
        let _reconnected_client = start_web_client_for_test(
            config_server_addr,
            machine_id,
            reconnected_core_manager.clone(),
        )
        .await;
        wait_for_validated_user(&mgr, machine_id).await;
        let replayed = wait_for_runtime_config(&reconnected_core_manager, instance_id, |config| {
            config.network_name.as_deref() == Some("managed-redelivered")
                && config.instance_recv_bps_limit == Some(654321)
        })
        .await;
        assert_eq!(
            replayed.network_name.as_deref(),
            Some("managed-redelivered")
        );
        assert_eq!(replayed.enable_kcp_proxy, Some(true));
        assert_eq!(replayed.instance_recv_bps_limit, Some(654321));

        webhook_server.abort();
    }

    /// A device with its own network list, like the GUI: a removal forgets the
    /// profile, a disable keeps it.
    #[derive(Default)]
    struct DeviceProfiles {
        profiles: std::sync::Mutex<HashSet<uuid::Uuid>>,
        stopped: std::sync::Mutex<HashSet<uuid::Uuid>>,
    }

    impl DeviceProfiles {
        fn contains(&self, instance_id: uuid::Uuid) -> bool {
            self.profiles.lock().unwrap().contains(&instance_id)
        }

        async fn wait_for_stopped(&self, instance_ids: &[uuid::Uuid]) {
            wait_for_condition(
                || async {
                    let stopped = self.stopped.lock().unwrap();
                    instance_ids.iter().all(|id| stopped.contains(id))
                },
                Duration::from_secs(12),
            )
            .await;
        }
    }

    #[async_trait::async_trait]
    impl WebClientHooks for DeviceProfiles {
        async fn post_run_network_instance(&self, instance_id: &uuid::Uuid) -> Result<(), String> {
            self.profiles.lock().unwrap().insert(*instance_id);
            self.stopped.lock().unwrap().remove(instance_id);
            Ok(())
        }

        async fn post_remove_network_instances(
            &self,
            instance_ids: &[uuid::Uuid],
        ) -> Result<(), String> {
            self.profiles
                .lock()
                .unwrap()
                .retain(|id| !instance_ids.contains(id));
            self.stopped.lock().unwrap().extend(instance_ids);
            Ok(())
        }

        async fn post_disable_network_instances(
            &self,
            instance_ids: &[uuid::Uuid],
        ) -> Result<(), String> {
            self.stopped.lock().unwrap().extend(instance_ids);
            Ok(())
        }
    }

    /// Waits until consecutive heartbeats report exactly the expected instances.
    /// A single match is not enough: the stopping instance triggers a heartbeat
    /// that can be reconciled before the console has stored the disabled state,
    /// and the console then restarts the network once before stopping it again.
    async fn wait_for_settled_instances(
        mgr: &ClientManager,
        (user_id, machine_id): (i32, uuid::Uuid),
        expected: &[uuid::Uuid],
    ) {
        let expected = expected.iter().copied().collect::<HashSet<_>>();
        tokio::time::timeout(Duration::from_secs(12), async {
            let mut matching_reports = HashSet::new();
            while matching_reports.len() < 3 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let Some(session) = mgr.get_session_by_machine_id(user_id, &machine_id) else {
                    continue;
                };
                let Some(req) = session.get_heartbeat_req().await else {
                    continue;
                };
                let reported = req
                    .running_network_instances
                    .into_iter()
                    .map(uuid::Uuid::from)
                    .collect::<HashSet<_>>();
                if reported == expected {
                    matching_reports.insert(req.report_time);
                } else {
                    matching_reports.clear();
                }
            }
        })
        .await
        .unwrap();
    }

    async fn unmanaged_console() -> (ClientManager, std::net::SocketAddr, (i32, uuid::Uuid)) {
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::from_millis(1_000, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let config_server_addr = add_random_udp_listener(&mut mgr).await;
        let user_id = mgr
            .db()
            .auto_create_user(MANAGED_CONFIG_TOKEN)
            .await
            .unwrap()
            .id;
        (mgr, config_server_addr, (user_id, uuid::Uuid::new_v4()))
    }

    async fn run_from_console(
        mgr: &ClientManager,
        identify: (i32, uuid::Uuid),
        instance_id: uuid::Uuid,
    ) {
        let config = serde_json::from_value(initial_managed_network_config(instance_id)).unwrap();
        mgr.handle_run_network_instance_with_source(identify, config, true, ConfigSource::Web)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn disabling_a_web_network_keeps_the_device_profile() {
        let (mgr, config_server_addr, identify) = unmanaged_console().await;
        let device = Arc::new(DeviceProfiles::default());
        let _client = start_web_client_with_hooks(
            config_server_addr,
            identify.1,
            Arc::new(native_instance_manager()),
            Some(device.clone()),
        )
        .await;
        wait_for_validated_user(&mgr, identify.1).await;
        let instance_id = uuid::Uuid::new_v4();
        run_from_console(&mgr, identify, instance_id).await;
        wait_for_settled_instances(&mgr, identify, &[instance_id]).await;

        mgr.handle_update_network_state(identify, instance_id, true)
            .await
            .unwrap();
        wait_for_settled_instances(&mgr, identify, &[]).await;
        assert!(device.contains(instance_id));
    }

    #[tokio::test]
    async fn reconnect_cleanup_forgets_only_networks_without_a_stored_config() {
        let (mgr, config_server_addr, identify) = unmanaged_console().await;
        let machine_id = identify.1;
        let core = Arc::new(native_instance_manager());
        let device = Arc::new(DeviceProfiles::default());
        let client = start_web_client_with_hooks(
            config_server_addr,
            machine_id,
            core.clone(),
            Some(device.clone()),
        )
        .await;
        wait_for_validated_user(&mgr, machine_id).await;

        let disabled_id = uuid::Uuid::new_v4();
        let deleted_id = uuid::Uuid::new_v4();
        for instance_id in [disabled_id, deleted_id] {
            run_from_console(&mgr, identify, instance_id).await;
        }
        wait_for_settled_instances(&mgr, identify, &[disabled_id, deleted_id]).await;

        mgr.handle_update_network_state(identify, disabled_id, true)
            .await
            .unwrap();
        wait_for_settled_instances(&mgr, identify, &[deleted_id]).await;

        // While the device is offline, its user starts the disabled network
        // again and the other network loses its configuration on the console.
        drop(client);
        let local: NetworkConfig =
            serde_json::from_value(initial_managed_network_config(disabled_id)).unwrap();
        let local = local.gen_config().unwrap();
        local.set_network_config_source(Some(ConfigSource::Web));
        core.run_network_instance(
            local,
            ConfigFileControl::new(None, ConfigFilePermission::default()),
        )
        .unwrap();
        device
            .post_run_network_instance(&disabled_id)
            .await
            .unwrap();
        mgr.db()
            .delete_network_configs(identify, &[deleted_id])
            .await
            .unwrap();

        // Neither network is enabled on the console, so reconnecting stops both.
        let _client = start_web_client_with_hooks(
            config_server_addr,
            machine_id,
            core.clone(),
            Some(device.clone()),
        )
        .await;
        device.wait_for_stopped(&[disabled_id, deleted_id]).await;
        assert!(
            device.contains(disabled_id),
            "a network the console only disabled must stay in the device's list"
        );
        assert!(!device.contains(deleted_id));
    }

    #[tokio::test]
    async fn webhook_reject_disconnects_and_revalidates_after_reconnect() {
        let webhook_state = TestWebhookState::with_blocked_second_validate([false, true]);
        let (webhook_config, webhook_server, webhook_state) =
            test_webhook_config_with_state(webhook_state).await;
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            HeartbeatPolicy::from_millis(0, 15_000).unwrap(),
            Arc::new(FeatureFlags::default()),
            webhook_config,
        );
        let config_server_addr = add_random_udp_listener(&mut mgr).await;
        let machine_id = uuid::Uuid::new_v4();
        let core_manager = Arc::new(native_instance_manager());
        let client =
            start_web_client_for_test(config_server_addr, machine_id, core_manager.clone()).await;

        let first_session_urls = wait_for_session_urls(&mgr).await;
        wait_for_validate_count(&webhook_state, 1).await;
        wait_for_validate_count(&webhook_state, 2).await;
        assert!(
            mgr.list_sessions().await.is_empty(),
            "invalid validate-token response must not authorize the session"
        );

        webhook_state.allow_second_validate();
        let user_id = wait_for_validated_user(&mgr, machine_id).await;
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let reconnected = mgr
                    .client_sessions
                    .iter()
                    .any(|entry| !first_session_urls.iter().any(|url| url == entry.key()));
                if reconnected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();

        assert!(
            client.is_connected(),
            "web client should reconnect after invalid session heartbeat failure"
        );
        assert!(webhook_state.validate_count() >= 2);
        assert!(
            mgr.get_session_by_machine_id(user_id, &machine_id)
                .is_some()
        );

        webhook_server.abort();
    }
}
