use std::sync::Arc;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
#[cfg(feature = "management")]
use easytier_core::management::UpdateControl;
use easytier_core::{
    config::toml::ConfigLoader as _,
    connectivity::{manual::ManualTunnelConnector, protocol::raw::TunnelDialer},
    management::{ConfigServerEndpoint, WebClientConfig},
    socket::IpVersion,
    tunnel::Tunnel,
};
use url::Url;

#[cfg(feature = "management")]
use crate::{
    common::os_info::collect_device_os_info, instance::config_storage::NativeConfigFileStorage,
    rpc_service::logger::NativeLoggerControl,
};
use crate::{
    common::{
        MachineIdOptions, config::TomlConfigLoader, constants::EASYTIER_VERSION,
        global_ctx::GlobalCtx, resolve_machine_id,
    },
    instance::{
        composition::runtime_one_shot_manual_connector,
        factory::{NativeInstanceFactory, NativeInstanceManager},
        host::NativeInstanceHost,
    },
    tunnel::TunnelScheme,
};

pub use easytier_core::management::InstanceMutationHooks as WebClientHooks;

pub struct WebClient {
    inner: easytier_core::management::WebClient<NativeInstanceFactory>,
}

impl WebClient {
    pub fn new<T, S, H>(
        connector: T,
        token: S,
        machine_id: uuid::Uuid,
        hostname: H,
        secure_mode: bool,
        manager: Arc<NativeInstanceManager>,
        hooks: Option<Arc<dyn WebClientHooks>>,
    ) -> Self
    where
        T: TunnelDialer + 'static,
        S: ToString,
        H: ToString,
    {
        Self::start(
            connector,
            token.to_string(),
            machine_id,
            hostname.to_string(),
            secure_mode,
            manager,
            hooks,
            #[cfg(feature = "management")]
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start<T: TunnelDialer + 'static>(
        connector: T,
        token: String,
        machine_id: uuid::Uuid,
        hostname: String,
        secure_mode: bool,
        manager: Arc<NativeInstanceManager>,
        hooks: Option<Arc<dyn WebClientHooks>>,
        #[cfg(feature = "management")] update: Option<Arc<dyn UpdateControl>>,
    ) -> Self {
        let config = WebClientConfig {
            token,
            machine_id,
            hostname,
            device_os: web_client_device_os_info(),
            easytier_version: EASYTIER_VERSION.to_owned(),
            secure_mode,
        };
        #[cfg(feature = "management")]
        let inner = easytier_core::management::WebClient::new(
            connector,
            config,
            manager,
            hooks.unwrap_or_else(|| Arc::new(DefaultHooks)),
            Arc::new(NativeConfigFileStorage),
            Arc::new(NativeLoggerControl),
            update,
        );
        #[cfg(not(feature = "management"))]
        let inner = easytier_core::management::WebClient::new(
            connector,
            config,
            manager,
            hooks.unwrap_or_else(|| Arc::new(DefaultHooks)),
            Arc::new(easytier_core::management::UnsupportedConfigFileStorage),
        );
        Self { inner }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }
}

#[cfg(feature = "management")]
fn web_client_device_os_info() -> easytier_proto::web::DeviceOsInfo {
    collect_device_os_info()
}

#[cfg(not(feature = "management"))]
fn web_client_device_os_info() -> easytier_proto::web::DeviceOsInfo {
    easytier_proto::web::DeviceOsInfo {
        os_type: std::env::consts::OS.to_owned(),
        version: String::new(),
        distribution: String::new(),
    }
}

pub struct DefaultHooks;

#[async_trait]
impl WebClientHooks for DefaultHooks {}

struct ConfigServerConnector {
    url: Url,
    connector: ManualTunnelConnector<NativeInstanceHost>,
}

#[async_trait]
impl TunnelDialer for ConfigServerConnector {
    async fn connect(&self) -> anyhow::Result<Box<dyn Tunnel>> {
        self.connector
            .connect(self.url.clone(), IpVersion::Both)
            .await
    }

    fn remote_url(&self) -> Url {
        self.url.clone()
    }
}

pub fn parse_config_server_endpoint(input: &str) -> anyhow::Result<ConfigServerEndpoint> {
    ConfigServerEndpoint::parse(input, |url| TunnelScheme::try_from(url).is_ok())
}

pub async fn run_web_client(
    config_server_url: &str,
    machine_id_options: MachineIdOptions,
    hostname: Option<String>,
    secure_mode: bool,
    manager: Arc<NativeInstanceManager>,
    hooks: Option<Arc<dyn WebClientHooks>>,
) -> Result<WebClient> {
    start_web_client(
        config_server_url,
        machine_id_options,
        hostname,
        secure_mode,
        manager,
        hooks,
        #[cfg(feature = "management")]
        None,
    )
    .await
}

/// Like [`run_web_client`], for a program that can replace itself.
#[cfg(feature = "management")]
pub(crate) async fn run_updatable_web_client(
    config_server_url: &str,
    machine_id_options: MachineIdOptions,
    hostname: Option<String>,
    secure_mode: bool,
    manager: Arc<NativeInstanceManager>,
    update: Arc<dyn UpdateControl>,
) -> Result<WebClient> {
    start_web_client(
        config_server_url,
        machine_id_options,
        hostname,
        secure_mode,
        manager,
        None,
        Some(update),
    )
    .await
}

async fn start_web_client(
    config_server_url: &str,
    machine_id_options: MachineIdOptions,
    hostname: Option<String>,
    secure_mode: bool,
    manager: Arc<NativeInstanceManager>,
    hooks: Option<Arc<dyn WebClientHooks>>,
    #[cfg(feature = "management")] update: Option<Arc<dyn UpdateControl>>,
) -> Result<WebClient> {
    let machine_id = resolve_machine_id(&machine_id_options)
        .with_context(|| "failed to resolve machine id for web client")?;
    let endpoint = parse_config_server_endpoint(config_server_url)?;

    let config = TomlConfigLoader::default();
    let global_ctx = Arc::new(GlobalCtx::new(config.clone()));
    let mut flags = global_ctx.get_flags();
    flags.bind_device = false;
    config.set_flags(flags.clone());
    global_ctx.set_flags(flags);
    let hostname =
        hostname.unwrap_or_else(|| gethostname::gethostname().to_string_lossy().to_string());
    let connector =
        runtime_one_shot_manual_connector(global_ctx, &config, manager.process_runtime())?;

    Ok(WebClient::start(
        ConfigServerConnector {
            url: endpoint.connect_url().clone(),
            connector,
        },
        endpoint.token().to_owned(),
        machine_id,
        hostname,
        secure_mode,
        manager,
        hooks,
        #[cfg(feature = "management")]
        update,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, atomic::AtomicBool};

    use crate::{common::MachineIdOptions, instance::factory::native_instance_manager};

    #[cfg(feature = "endpoint-discovery")]
    #[tokio::test]
    async fn config_server_short_link_uses_existing_http_redirect_connector() {
        use super::*;
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::TcpListener,
        };

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let input = format!("http://{}/join/short-token", http.local_addr().unwrap());
        let endpoint = parse_config_server_endpoint(&input).unwrap();
        let server = tokio::spawn(async move {
            let mut stream = BufReader::new(http.accept().await.unwrap().0);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut request).await.unwrap(), 0);
            }
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: tcp://{target_addr}\r\nContent-Length: 0\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            request
        });

        let manager = native_instance_manager();
        let config = TomlConfigLoader::default();
        let ctx = Arc::new(GlobalCtx::new(config.clone()));
        let mut flags = ctx.get_flags();
        flags.bind_device = false;
        config.set_flags(flags.clone());
        ctx.set_flags(flags);
        let connector = ConfigServerConnector {
            url: endpoint.connect_url().clone(),
            connector: runtime_one_shot_manual_connector(ctx, &config, manager.process_runtime())
                .unwrap(),
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let _tunnel = connector.connect().await.unwrap();
            assert!(server.await.unwrap().starts_with("GET /join/short-token "));
            target.accept().await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_manager_wait() {
        let manager = Arc::new(native_instance_manager());
        let temp_dir = tempfile::tempdir().unwrap();
        let client = super::run_web_client(
            format!("ring://{}/test", uuid::Uuid::new_v4()).as_str(),
            MachineIdOptions {
                explicit_machine_id: None,
                state_dir: Some(temp_dir.path().to_path_buf()),
            },
            None,
            false,
            manager.clone(),
            None,
        )
        .await
        .unwrap();
        let sleep_finish = Arc::new(AtomicBool::new(false));
        let sleep_finish_clone = sleep_finish.clone();

        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            sleep_finish_clone.store(true, std::sync::atomic::Ordering::Relaxed);
            drop(client);
        });

        manager.wait().await;
        assert!(sleep_finish.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_run_web_client_with_unreachable_config_server() {
        let manager = Arc::new(native_instance_manager());
        let temp_dir = tempfile::tempdir().unwrap();
        let client = super::run_web_client(
            "udp://config-server.invalid:22020/test",
            MachineIdOptions {
                explicit_machine_id: None,
                state_dir: Some(temp_dir.path().to_path_buf()),
            },
            None,
            false,
            manager,
            None,
        )
        .await
        .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!client.is_connected());
    }
}
