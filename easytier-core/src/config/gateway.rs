use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use easytier_proto::common::{PortForwardConfigPb, SocketType};

/// Runtime configuration for the core-owned SOCKS and port-forward gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRuntimeConfig {
    pub socks5_bind: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_auth: Option<Socks5Credentials>,
    pub port_forwards: Vec<PortForwardConfig>,
}

/// A single credential pair. Only an absent pair permits anonymous access.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Credentials {
    pub(crate) username: String,
    pub(crate) password: String,
}

impl std::fmt::Debug for Socks5Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Socks5Credentials(<redacted>)")
    }
}

/// Validate both TOML input and URLs supplied directly through ConfigLoader.
pub(crate) fn parse_socks5_proxy(
    url: &url::Url,
) -> anyhow::Result<(SocketAddr, Option<Socks5Credentials>)> {
    anyhow::ensure!(
        url.scheme() == "socks5"
            && matches!(url.path(), "" | "/")
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid socks5_proxy URL"
    );
    let host = url.host_str().unwrap_or_default();
    let port = url
        .port()
        .ok_or_else(|| anyhow::anyhow!("socks5_proxy requires a port"))?;
    let bind = format!("{host}:{port}")
        .parse()
        .map_err(|_| anyhow::anyhow!("socks5_proxy requires a single IP:port"))?;
    Ok((bind, Socks5Credentials::from_url(url)?))
}

impl Socks5Credentials {
    /// RFC 1929 counts bytes after URL decoding, not characters or escape sequences.
    fn from_url(url: &url::Url) -> anyhow::Result<Option<Self>> {
        if url.username().is_empty() && url.password().is_none() {
            return Ok(None);
        }
        let decode = |value: &str| -> anyhow::Result<String> {
            let value = percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .map_err(|_| anyhow::anyhow!("invalid UTF-8 in socks5_proxy credentials"))?;
            anyhow::ensure!(
                (1..=255).contains(&value.len()),
                "socks5_proxy requires both username and password (1-255 bytes each)"
            );
            Ok(value.into_owned())
        };
        Ok(Some(Self {
            username: decode(url.username())?,
            password: decode(url.password().unwrap_or_default())?,
        }))
    }
}

/// One TCP or UDP port-forward rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortForwardConfig {
    pub bind_addr: SocketAddr,
    pub dst_addr: SocketAddr,
    pub proto: String,
}

impl From<PortForwardConfigPb> for PortForwardConfig {
    fn from(config: PortForwardConfigPb) -> Self {
        let (bind_addr, dst_addr) = config.socket_addrs();
        Self {
            bind_addr,
            dst_addr,
            proto: match SocketType::try_from(config.socket_type) {
                Ok(SocketType::Tcp) => "tcp".to_string(),
                Ok(SocketType::Udp) => "udp".to_string(),
                _ => "tcp".to_string(),
            },
        }
    }
}

impl From<PortForwardConfig> for PortForwardConfigPb {
    fn from(config: PortForwardConfig) -> Self {
        let socket_type = if config.proto.eq_ignore_ascii_case("udp") {
            SocketType::Udp
        } else {
            SocketType::Tcp
        };
        Self::new(socket_type, config.bind_addr, Some(config.dst_addr), None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRuntimeConfig {
    pub enable_exit_node: bool,
    pub no_tun: bool,
    pub forward_by_system: bool,
    pub force_smoltcp: bool,
    pub icmp_failure_is_fatal: bool,
    pub udp_response_ipv4_mtu: usize,
}

impl ProxyRuntimeConfig {
    pub fn should_start(self, has_proxy_networks: bool) -> bool {
        if !has_proxy_networks && !self.enable_exit_node && !self.no_tun {
            return false;
        }

        !self.forward_by_system || self.no_tun
    }
}

impl Default for ProxyRuntimeConfig {
    fn default() -> Self {
        Self {
            enable_exit_node: false,
            no_tun: false,
            forward_by_system: false,
            force_smoltcp: false,
            icmp_failure_is_fatal: false,
            udp_response_ipv4_mtu: 1280,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProxyRuntimeConfig;

    #[test]
    fn proxy_startup_policy_preserves_runtime_modes() {
        assert!(!ProxyRuntimeConfig::default().should_start(false));
        assert!(ProxyRuntimeConfig::default().should_start(true));
        assert!(
            ProxyRuntimeConfig {
                enable_exit_node: true,
                ..Default::default()
            }
            .should_start(false)
        );
        assert!(
            ProxyRuntimeConfig {
                no_tun: true,
                ..Default::default()
            }
            .should_start(false)
        );
    }

    #[test]
    fn proxy_startup_policy_preserves_system_forwarding_rules() {
        assert!(
            !ProxyRuntimeConfig {
                forward_by_system: true,
                ..Default::default()
            }
            .should_start(true)
        );
        assert!(
            !ProxyRuntimeConfig {
                enable_exit_node: true,
                forward_by_system: true,
                ..Default::default()
            }
            .should_start(false)
        );
        assert!(
            ProxyRuntimeConfig {
                no_tun: true,
                forward_by_system: true,
                ..Default::default()
            }
            .should_start(false)
        );
    }

    #[test]
    fn proxy_runtime_defaults_preserve_udp_mtu() {
        assert_eq!(ProxyRuntimeConfig::default().udp_response_ipv4_mtu, 1280);
    }
}
