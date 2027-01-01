//! Versioned, serialized inputs accepted by the WASI instance lifecycle ABI.

use serde::{Deserialize, Serialize};

use crate::{
    config::toml::TomlConfig, connectivity::connector_host::HostConnectorEnvironmentSnapshot,
};

pub(crate) const WASI_CORE_INSTANCE_CONFIG_VERSION: u32 =
    crate::wasi::abi::CORE_INSTANCE_CONFIG_VERSION;
#[cfg(all(target_os = "wasi", feature = "management"))]
pub(crate) const WASI_WEB_CLIENT_CONFIG_VERSION: u32 = crate::wasi::abi::WEB_CLIENT_CONFIG_VERSION;

pub(crate) const WASI_CORE_INSTANCE_UPDATE_CONFIG_VERSION: u32 =
    crate::wasi::abi::CORE_INSTANCE_UPDATE_CONFIG_VERSION;

/// Versioned dynamic environment update payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WasiCoreInstanceUpdateConfig {
    pub version: u32,
    pub environment: HostConnectorEnvironmentSnapshot,
}

impl WasiCoreInstanceUpdateConfig {
    pub fn decode(payload: &[u8]) -> anyhow::Result<Self> {
        let update: Self = serde_json::from_slice(payload)?;
        if update.version != WASI_CORE_INSTANCE_UPDATE_CONFIG_VERSION {
            anyhow::bail!(
                "unsupported host core instance update config version: {}",
                update.version
            );
        }
        Ok(update)
    }
}

/// Versioned payload accepted by host-driven instance frontends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WasiCoreInstanceCreateConfig {
    pub version: u32,
    pub config: String,
    pub environment: HostConnectorEnvironmentSnapshot,
}

impl WasiCoreInstanceCreateConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.version != WASI_CORE_INSTANCE_CONFIG_VERSION {
            anyhow::bail!(
                "unsupported host core instance config version: {}",
                self.version
            );
        }
        Ok(())
    }

    pub fn parse_config(&self) -> anyhow::Result<TomlConfig> {
        TomlConfig::new_from_str_with_source("WASI create config", &self.config)
    }
}

#[cfg(all(target_os = "wasi", feature = "management"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WasiWebClientCreateConfig {
    pub version: u32,
    pub endpoint: String,
    pub machine_id: String,
    pub hostname: String,
    pub secure_mode: bool,
    pub os_type: String,
    pub environment: HostConnectorEnvironmentSnapshot,
}

#[cfg(all(target_os = "wasi", feature = "management"))]
impl WasiWebClientCreateConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.version != WASI_WEB_CLIENT_CONFIG_VERSION {
            anyhow::bail!(
                "unsupported host WebClient config version: {}",
                self.version
            );
        }
        uuid::Uuid::parse_str(&self.machine_id)?;
        Ok(())
    }
}

#[cfg(feature = "wasm-host-tunnel")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WasiHostTunnelMetadata {
    pub version: u32,
    pub local_url: url::Url,
    pub remote_url: url::Url,
    #[serde(default)]
    pub resolved_remote_url: Option<url::Url>,
}

#[cfg(feature = "wasm-host-tunnel")]
impl WasiHostTunnelMetadata {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if self.version != crate::wasi::abi::HOST_TUNNEL_ABI_VERSION {
            anyhow::bail!("unsupported host tunnel ABI version: {}", self.version);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_update_checks_version_and_snapshot_together() {
        let environment = HostConnectorEnvironmentSnapshot {
            mapped_listeners: vec!["wss://relay.example.org/".parse().unwrap()],
            protected_tcp_ports: vec![443],
            ..Default::default()
        };
        let version = WASI_CORE_INSTANCE_UPDATE_CONFIG_VERSION;
        let mut payload = serde_json::json!({"version": version, "environment": environment});
        let decode = |value: &serde_json::Value| {
            WasiCoreInstanceUpdateConfig::decode(&serde_json::to_vec(value).unwrap())
        };
        assert_eq!(decode(&payload).unwrap().environment, environment);
        payload["version"] = (version + 1).into();
        assert!(decode(&payload).is_err());
        payload["version"] = version.into();
        payload["environment"]["mapped_listeners"][0] = "wss://192.0.2.999:443/".into();
        assert!(decode(&payload).is_err());
    }

    #[cfg(feature = "wasm-host-tunnel")]
    #[test]
    fn host_tunnel_metadata_accepts_transport_neutral_urls() {
        let metadata = WasiHostTunnelMetadata {
            version: crate::wasi::abi::HOST_TUNNEL_ABI_VERSION,
            local_url: "test-tunnel://listener.example/".parse().unwrap(),
            remote_url: "test-tunnel://peer.example/".parse().unwrap(),
            resolved_remote_url: None,
        };

        metadata.validate().unwrap();
    }
}
