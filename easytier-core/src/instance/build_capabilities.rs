//! Compile-time capability selection for portable Instance validation.
//!
//! Cargo features are localized here so configuration validation remains one
//! unconditional path in `CoreInstance`.

use crate::config::{peers::PeerRuntimeSnapshot, runtime::CoreRuntimeConfig};

use super::CoreInstanceConfig;

const DHCP_IPV4_AVAILABLE: bool = cfg!(feature = "dhcp-ipv4");
const DHCP_IPV6_AVAILABLE: bool = cfg!(feature = "dhcp-ipv6");
const SMOLTCP_GATEWAY_AVAILABLE: bool = cfg!(feature = "proxy-smoltcp-stack");
const PACKET_PROXY_AVAILABLE: bool = cfg!(feature = "proxy-packet");
const PROXY_CIDR_MONITOR_AVAILABLE: bool = cfg!(feature = "proxy-cidr-monitor");
const WRAPPED_TRANSPORT_AVAILABLE: bool = cfg!(feature = "wrapped-transport");
const PUBLIC_IPV6_AVAILABLE: bool = cfg!(feature = "public-ipv6-provider");
const VPN_PORTAL_AVAILABLE: bool = cfg!(feature = "vpn-portal");

fn require(available: bool, requested: bool, capability: &str) -> anyhow::Result<()> {
    if requested && !available {
        anyhow::bail!("this build does not include {capability}");
    }
    Ok(())
}

fn validate_snapshot(
    runtime: &CoreRuntimeConfig,
    peer: &PeerRuntimeSnapshot,
) -> anyhow::Result<()> {
    let core = &peer.runtime.core;
    let has_derp_peer = peer
        .pinned_peers
        .iter()
        .any(|(url, _)| url.scheme() == "derp");
    if has_derp_peer {
        require(cfg!(feature = "derp"), true, "DERP discovery")?;
        crate::tunnel::encrypt::validate_algorithm(&peer.flags.encryption_algorithm)?;
        let identity = &peer.runtime.network_identity;
        crate::config::validate_derp_settings(
            &identity.network_name,
            identity.network_secret.as_deref(),
        )?;
        anyhow::ensure!(
            peer.runtime
                .secure_mode
                .as_ref()
                .is_some_and(|config| config.enabled),
            "DERP requires secure mode"
        );
    }
    require(DHCP_IPV4_AVAILABLE, runtime.dhcp_ipv4, "DHCP IPv4")?;
    require(DHCP_IPV6_AVAILABLE, runtime.dhcp_ipv6, "DHCP IPv6")?;
    require(
        SMOLTCP_GATEWAY_AVAILABLE,
        runtime.gateway.socks5_bind.is_some() || !runtime.gateway.port_forwards.is_empty(),
        "the smoltcp gateway",
    )?;
    require(
        PROXY_CIDR_MONITOR_AVAILABLE,
        runtime
            .manual_routes
            .as_ref()
            .is_some_and(|routes| !routes.is_empty()),
        "the proxy CIDR monitor",
    )?;
    require(
        WRAPPED_TRANSPORT_AVAILABLE,
        !core.routes.proxy_networks.is_empty(),
        "proxy routing services",
    )?;
    require(
        PACKET_PROXY_AVAILABLE,
        runtime
            .proxy
            .should_start(!core.routes.proxy_networks.is_empty()),
        "packet proxy services",
    )?;
    require(
        PUBLIC_IPV6_AVAILABLE,
        runtime.public_ipv6_auto
            || runtime.public_ipv6_provider.provider_enabled
            || runtime.public_ipv6_provider.configured_prefix.is_some(),
        "public IPv6 services",
    )?;
    Ok(())
}

impl CoreInstanceConfig {
    /// Run the side-effect-free startup checks before replacing a running instance.
    pub fn validate_before_replacement(&self) -> anyhow::Result<()> {
        self.validate_build_capabilities()?;
        self.connectivity.runtime.public_ipv6_provider.validate()?;
        crate::config::gateway::port_forwards_by_bind(
            &self.connectivity.runtime.gateway.port_forwards,
        )?;
        Ok(())
    }

    /// Check that this build supports the services requested by the configuration.
    pub fn validate_build_capabilities(&self) -> anyhow::Result<()> {
        validate_snapshot(&self.connectivity.runtime, &self.peer.snapshot)?;
        anyhow::ensure!(
            !self
                .peer
                .snapshot
                .pinned_peers
                .iter()
                .any(|(url, _)| url.scheme() == "derp")
                || self.connectivity.startup_plan.connectivity == super::CoreConnectivityMode::Full,
            "DERP discovery requires full connectivity"
        );
        let flags = &self.peer.snapshot.flags;
        if flags.enable_encryption {
            crate::tunnel::encrypt::validate_algorithm(&flags.encryption_algorithm)?;
        }
        require(
            VPN_PORTAL_AVAILABLE,
            self.vpn_portal.is_some(),
            "the VPN portal",
        )
    }
}

pub(super) fn validate_runtime(
    config: &crate::config::runtime::CoreInstanceRuntimeConfig,
) -> anyhow::Result<()> {
    validate_snapshot(&config.services, &config.peer)
}
