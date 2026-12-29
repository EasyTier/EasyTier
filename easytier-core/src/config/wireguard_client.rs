//! Minimal WireGuard client configuration model and validation.

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};

/// Default name assigned to an unnamed WireGuard client connection.
pub const DEFAULT_WIREGUARD_CLIENT_NAME: &str = "default";

/// Maximum number of concurrent external WireGuard client connections per node.
pub const MAX_WIREGUARD_CLIENTS: usize = 16;

/// Default PersistentKeepalive interval in seconds when omitted in config.
pub const DEFAULT_WIREGUARD_PERSISTENT_KEEPALIVE_SECS: u16 = 25;

/// Default WireGuard tunnel MTU in bytes.
pub const DEFAULT_WIREGUARD_MTU: u16 = 1420;

/// Minimum allowed IPv4 MTU (RFC 791).
pub const MIN_WIREGUARD_MTU: u16 = 576;

const REDACTED_SECRET: &str = "<redacted>";

/// Parsed WireGuard peer endpoint (`ip:port`, `[ipv6]:port`, or `host:port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireGuardEndpoint {
    SocketAddr(SocketAddr),
    HostPort { host: String, port: u16 },
}

impl WireGuardEndpoint {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        anyhow::ensure!(!trimmed.is_empty(), "WireGuard endpoint must not be empty");
        anyhow::ensure!(
            !trimmed.contains("://"),
            "WireGuard endpoint must be host:port without a URL scheme: {trimmed}"
        );

        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            anyhow::ensure!(
                addr.port() != 0,
                "WireGuard endpoint port must be non-zero: {trimmed}"
            );
            return Ok(Self::SocketAddr(addr));
        }

        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((host, port_str)) = rest.rsplit_once("]:") else {
                anyhow::bail!("invalid bracketed IPv6 WireGuard endpoint: {trimmed}");
            };
            let ip: std::net::Ipv6Addr = host.parse().with_context(|| {
                format!("invalid IPv6 address in WireGuard endpoint: {trimmed}")
            })?;
            let port: u16 = port_str
                .parse()
                .with_context(|| format!("invalid port in WireGuard endpoint: {trimmed}"))?;
            anyhow::ensure!(
                port != 0,
                "WireGuard endpoint port must be non-zero: {trimmed}"
            );
            return Ok(Self::SocketAddr(SocketAddr::new(ip.into(), port)));
        }

        let Some((host, port_str)) = trimmed.rsplit_once(':') else {
            anyhow::bail!("WireGuard endpoint must include a port (host:port): {trimmed}");
        };
        anyhow::ensure!(
            !host.is_empty(),
            "WireGuard endpoint host must not be empty: {trimmed}"
        );
        anyhow::ensure!(
            !host.contains(':') && !host.contains('/') && !host.chars().any(char::is_whitespace),
            "invalid host in WireGuard endpoint: {trimmed}"
        );
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port in WireGuard endpoint: {trimmed}"))?;
        anyhow::ensure!(
            port != 0,
            "WireGuard endpoint port must be non-zero: {trimmed}"
        );

        Ok(Self::HostPort {
            host: host.to_owned(),
            port,
        })
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::SocketAddr(addr) => addr.port(),
            Self::HostPort { port, .. } => *port,
        }
    }
}

impl fmt::Display for WireGuardEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SocketAddr(addr) => write!(formatter, "{addr}"),
            Self::HostPort { host, port } => write!(formatter, "{host}:{port}"),
        }
    }
}

/// Minimal WireGuard client configuration stored in `[vpn_portal_config.client]`
/// or `[[vpn_portal_config.external_clients]]`.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireGuardClientConfig {
    /// Connection name (unique within a node; defaults to `"default"` when omitted).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Whether this WireGuard client is enabled (`None` defaults to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Client Curve25519 private key in standard base64 (32 bytes).
    pub private_key: String,
    /// Client tunnel IPv4 address (e.g. `10.0.0.2/24` or `10.0.0.2/32`).
    pub address: cidr::Ipv4Inet,
    /// Remote WireGuard server Curve25519 public key in standard base64 (32 bytes).
    pub peer_public_key: String,
    /// Optional WireGuard preshared key in standard base64 (32 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// Remote WireGuard server endpoint (`host:port`, `ipv4:port`, or `[ipv6]:port`).
    pub endpoint: String,
    /// IPv4 CIDRs allowed through the WireGuard tunnel.
    #[serde(default)]
    pub allowed_ips: Vec<cidr::Ipv4Cidr>,
    /// PersistentKeepalive interval in seconds (`None` defaults to 25; `Some(0)` disables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
    /// Tunnel MTU in bytes (`None` defaults to 1420).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
}

impl fmt::Debug for WireGuardClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardClientConfig")
            .field("name", &self.normalized_name())
            .field("enabled", &self.enabled)
            .field(
                "private_key",
                &(!self.private_key.is_empty()).then_some(REDACTED_SECRET),
            )
            .field("address", &self.address)
            .field("peer_public_key", &self.peer_public_key)
            .field(
                "preshared_key",
                &self
                    .preshared_key
                    .as_deref()
                    .filter(|key| !key.is_empty())
                    .map(|_| REDACTED_SECRET),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("mtu", &self.mtu)
            .finish()
    }
}

impl WireGuardClientConfig {
    /// Returns the trimmed connection name, defaulting to `"default"` when empty.
    pub fn normalized_name(&self) -> String {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            DEFAULT_WIREGUARD_CLIENT_NAME.to_owned()
        } else {
            trimmed.to_owned()
        }
    }

    /// Returns `true` unless `enabled` is explicitly `Some(false)`.
    pub fn is_enabled(&self) -> bool {
        self.enabled != Some(false)
    }

    /// Resolves the effective PersistentKeepalive interval (`Some(0)` disables it).
    pub fn effective_persistent_keepalive(&self) -> Option<u16> {
        match self.persistent_keepalive {
            None => Some(DEFAULT_WIREGUARD_PERSISTENT_KEEPALIVE_SECS),
            Some(0) => None,
            Some(seconds) => Some(seconds),
        }
    }

    /// Resolves the effective MTU in bytes.
    pub fn effective_mtu(&self) -> u16 {
        self.mtu.unwrap_or(DEFAULT_WIREGUARD_MTU)
    }

    /// Redacts secret key material in place for safe config dumps.
    pub fn redact_secrets(&mut self) {
        if !self.private_key.is_empty() {
            self.private_key = REDACTED_SECRET.to_owned();
        }
        if let Some(psk) = self.preshared_key.as_mut()
            && !psk.is_empty()
        {
            *psk = REDACTED_SECRET.to_owned();
        }
    }

    /// Validates all fields and decodes keys/endpoint into a runtime-ready config.
    pub fn validate(&self) -> anyhow::Result<ValidatedWireGuardClientConfig> {
        let name = self.normalized_name();
        anyhow::ensure!(
            name.len() <= 63 && !name.chars().any(|c| c.is_whitespace() || c.is_control()),
            "WireGuard client name must be 1..=63 non-whitespace characters: {name:?}"
        );
        let private_key = decode_wireguard_key("private_key", &self.private_key, true)?;
        let peer_public_key = decode_wireguard_key("peer_public_key", &self.peer_public_key, true)?;
        let preshared_key = match self.preshared_key.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(encoded) => Some(decode_wireguard_key("preshared_key", encoded, false)?),
        };
        let endpoint = WireGuardEndpoint::parse(&self.endpoint)?;

        anyhow::ensure!(
            !self.allowed_ips.is_empty(),
            "WireGuard client allowed_ips must contain at least one IPv4 CIDR"
        );

        let mtu = self.effective_mtu();
        anyhow::ensure!(
            mtu >= MIN_WIREGUARD_MTU,
            "WireGuard client MTU must be at least {MIN_WIREGUARD_MTU} bytes, got {mtu}"
        );

        let public_key =
            *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key))
                .as_bytes();
        anyhow::ensure!(
            public_key != peer_public_key,
            "WireGuard client peer_public_key must not equal the local public key"
        );

        Ok(ValidatedWireGuardClientConfig {
            name,
            private_key,
            public_key,
            address: self.address,
            peer_public_key,
            preshared_key,
            endpoint_raw: endpoint.to_string(),
            endpoint,
            allowed_ips: self.allowed_ips.clone(),
            persistent_keepalive: self.effective_persistent_keepalive(),
            mtu,
        })
    }
}

/// Validates a list of external WireGuard client configurations and returns
/// all enabled validated entries.
pub fn validate_wireguard_clients(
    configs: &[WireGuardClientConfig],
) -> anyhow::Result<Vec<ValidatedWireGuardClientConfig>> {
    anyhow::ensure!(
        configs.len() <= MAX_WIREGUARD_CLIENTS,
        "at most {MAX_WIREGUARD_CLIENTS} external WireGuard client connections are supported"
    );
    let mut seen_names = std::collections::BTreeSet::new();
    let mut validated = Vec::new();
    for cfg in configs {
        let name = cfg.normalized_name();
        anyhow::ensure!(
            seen_names.insert(name.clone()),
            "duplicate WireGuard client connection name: {name}"
        );
        if cfg.is_enabled() {
            validated.push(
                cfg.validate()
                    .with_context(|| format!("invalid WireGuard client connection '{name}'"))?,
            );
        }
    }
    Ok(validated)
}

/// Validated, decoded WireGuard client configuration consumed by tunnel and bridge runtimes.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedWireGuardClientConfig {
    pub name: String,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub address: cidr::Ipv4Inet,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: WireGuardEndpoint,
    pub endpoint_raw: String,
    pub allowed_ips: Vec<cidr::Ipv4Cidr>,
    pub persistent_keepalive: Option<u16>,
    pub mtu: u16,
}

impl fmt::Debug for ValidatedWireGuardClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedWireGuardClientConfig")
            .field("name", &self.name)
            .field("private_key", &REDACTED_SECRET)
            .field("public_key", &self.public_key_base64())
            .field("address", &self.address)
            .field("peer_public_key", &self.peer_public_key_base64())
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| REDACTED_SECRET),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("mtu", &self.mtu)
            .finish()
    }
}

impl ValidatedWireGuardClientConfig {
    pub fn local_ipv4(&self) -> Ipv4Addr {
        self.address.address()
    }

    /// Standard WireGuard cryptokey routing check for IPv4 addresses.
    pub fn allows_ipv4(&self, ip: Ipv4Addr) -> bool {
        self.allowed_ips.iter().any(|cidr| cidr.contains(&ip))
    }

    pub fn public_key_base64(&self) -> String {
        BASE64_STANDARD.encode(self.public_key)
    }

    pub fn peer_public_key_base64(&self) -> String {
        BASE64_STANDARD.encode(self.peer_public_key)
    }
}

fn decode_wireguard_key(
    field_name: &str,
    encoded: &str,
    reject_all_zero: bool,
) -> anyhow::Result<[u8; 32]> {
    let trimmed = encoded.trim();
    anyhow::ensure!(
        !trimmed.is_empty(),
        "WireGuard client {field_name} must not be empty"
    );
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .with_context(|| format!("invalid base64 WireGuard client {field_name}"))?;
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard client {field_name} must be 32 bytes"))?;
    if reject_all_zero {
        anyhow::ensure!(
            key != [0u8; 32],
            "WireGuard client {field_name} must not be all zeros"
        );
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> WireGuardClientConfig {
        let client_secret = x25519_dalek::StaticSecret::from([7u8; 32]);
        let server_secret = x25519_dalek::StaticSecret::from([9u8; 32]);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);

        WireGuardClientConfig {
            name: String::new(),
            enabled: None,
            private_key: BASE64_STANDARD.encode(client_secret.to_bytes()),
            address: "10.8.0.2/24".parse().unwrap(),
            peer_public_key: BASE64_STANDARD.encode(server_public.as_bytes()),
            preshared_key: Some(BASE64_STANDARD.encode([3u8; 32])),
            endpoint: "198.51.100.10:51820".to_owned(),
            allowed_ips: vec![
                "10.8.0.1/32".parse().unwrap(),
                "192.168.50.0/24".parse().unwrap(),
            ],
            persistent_keepalive: None,
            mtu: None,
        }
    }

    #[test]
    fn validates_standard_config_and_applies_defaults() {
        let config = sample_config();
        assert!(config.is_enabled());

        let validated = config.validate().unwrap();
        assert_eq!(validated.local_ipv4(), Ipv4Addr::new(10, 8, 0, 2));
        assert_eq!(
            validated.endpoint,
            WireGuardEndpoint::SocketAddr("198.51.100.10:51820".parse().unwrap())
        );
        assert_eq!(
            validated.persistent_keepalive,
            Some(DEFAULT_WIREGUARD_PERSISTENT_KEEPALIVE_SECS)
        );
        assert_eq!(validated.mtu, DEFAULT_WIREGUARD_MTU);
        assert_eq!(validated.preshared_key, Some([3u8; 32]));
        assert!(validated.allows_ipv4(Ipv4Addr::new(10, 8, 0, 1)));
        assert!(validated.allows_ipv4(Ipv4Addr::new(192, 168, 50, 42)));
        assert!(!validated.allows_ipv4(Ipv4Addr::new(10, 8, 0, 3)));
    }

    #[test]
    fn supports_ipv6_and_domain_endpoints() {
        assert_eq!(
            WireGuardEndpoint::parse("[2001:db8::1]:51820").unwrap(),
            WireGuardEndpoint::SocketAddr("[2001:db8::1]:51820".parse().unwrap())
        );
        assert_eq!(
            WireGuardEndpoint::parse("wg.example.com:51820").unwrap(),
            WireGuardEndpoint::HostPort {
                host: "wg.example.com".to_owned(),
                port: 51820,
            }
        );

        for invalid in [
            "",
            "wg.example.com",
            "wg.example.com:0",
            "198.51.100.10:0",
            "udp://198.51.100.10:51820",
            "[2001:db8::1]",
            "[2001:db8::1]:0",
            ":51820",
            "bad host:51820",
        ] {
            assert!(
                WireGuardEndpoint::parse(invalid).is_err(),
                "expected invalid endpoint: {invalid}"
            );
        }
    }

    #[test]
    fn validates_keys_allowed_ips_keepalive_and_mtu() {
        let mut cfg = sample_config();
        cfg.persistent_keepalive = Some(0);
        cfg.preshared_key = Some("   ".to_owned());
        cfg.mtu = Some(1360);
        let validated = cfg.validate().unwrap();
        assert_eq!(validated.persistent_keepalive, None);
        assert_eq!(validated.preshared_key, None);
        assert_eq!(validated.mtu, 1360);

        let mut bad_key = sample_config();
        bad_key.private_key = "not-base64!!!".to_owned();
        assert!(bad_key.validate().is_err());

        let mut short_key = sample_config();
        short_key.peer_public_key = BASE64_STANDARD.encode([1u8; 16]);
        assert!(short_key.validate().is_err());

        let mut zero_key = sample_config();
        zero_key.private_key = BASE64_STANDARD.encode([0u8; 32]);
        assert!(zero_key.validate().is_err());

        let mut self_peer = sample_config();
        let client_public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([7u8; 32]));
        self_peer.peer_public_key = BASE64_STANDARD.encode(client_public.as_bytes());
        assert!(self_peer.validate().is_err());

        let mut empty_allowed = sample_config();
        empty_allowed.allowed_ips.clear();
        assert!(empty_allowed.validate().is_err());

        let mut tiny_mtu = sample_config();
        tiny_mtu.mtu = Some(MIN_WIREGUARD_MTU - 1);
        assert!(tiny_mtu.validate().is_err());
    }

    #[test]
    fn debug_and_redaction_hide_secrets() {
        let mut cfg = sample_config();
        let raw_private = cfg.private_key.clone();
        let raw_psk = cfg.preshared_key.clone().unwrap();

        let debug_text = format!("{cfg:?}");
        assert!(!debug_text.contains(&raw_private));
        assert!(!debug_text.contains(&raw_psk));
        assert!(debug_text.contains(REDACTED_SECRET));

        let validated = cfg.validate().unwrap();
        let validated_debug = format!("{validated:?}");
        assert!(!validated_debug.contains(&raw_private));
        assert!(!validated_debug.contains(&raw_psk));

        cfg.redact_secrets();
        assert_eq!(cfg.private_key, REDACTED_SECRET);
        assert_eq!(cfg.preshared_key.as_deref(), Some(REDACTED_SECRET));
    }
}
