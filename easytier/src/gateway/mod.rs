#[cfg(feature = "icmp-proxy")]
pub mod icmp_proxy;

#[cfg(feature = "kcp")]
pub mod kcp_proxy;

#[cfg(feature = "quic")]
pub use easytier_core::gateway::quic_proxy;
