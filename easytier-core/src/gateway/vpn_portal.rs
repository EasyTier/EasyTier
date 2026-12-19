//! Protocol-neutral portal runtime and host adapter seam.

mod runtime;

pub use runtime::{
    DEFAULT_MAGIC_DNS_IP, DEFAULT_WIREGUARD_MTU, MAX_VPN_PORTAL_CLIENTS, PortalClientConfig,
    PortalClientConfigPlan, PortalClientInfoSnapshot, PortalClientState, PortalHost,
    PortalInfoSnapshot, PortalListener, PortalModule, PortalRuntimeConfig, PortalSession,
    validate_clients,
};
