//! Native `boringtun`-backed WireGuard client tunnel implementation.

mod tunnel;

pub use tunnel::{WireGuardClientTunnel, WireGuardClientTunnelHost, WireGuardClientTunnelOptions};
