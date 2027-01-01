//! Opt-in Linux socket-scoped same-subnet gateway leases.
//!
//! Only a private full-fwmark policy rule and its private-table /32 are added;
//! unmarked sockets, main routes, connected routes and defaults are untouched.
//! The caller must authorize and pin the peer before requesting a lease.
//!
//! A serialized process-wide worker owns mutations and retries cleanup. Drop
//! only queues release. A separate watchdog invalidates stale leases within two
//! seconds even if iproute2 stalls. A parent tunnel must observe invalidated().
//! Normal process exit must await shutdown() to drain even still-held leases.
//!
//! SIGKILL cannot run cleanup: orphaned rules/routes remain scoped to the random
//! socket mark. iproute2 offers no atomic compare-and-delete against a concurrent
//! privileged administrator; cleanup checks the full read-back record and uses
//! all installed selectors, never a broad delete or replace. Identical external
//! recreations are indistinguishable. Timed-out mutations are not claimed.

use easytier_core::{connectivity::gateway_fallback::GatewayRoute, socket::SocketContext};
use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
mod ip;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(test, target_os = "linux"))]
mod netns_tests;
#[cfg(target_os = "linux")]
mod policy;

pub(crate) async fn acquire(
    target: Ipv4Addr,
    context: SocketContext,
) -> anyhow::Result<Option<GatewayRoute>> {
    #[cfg(target_os = "linux")]
    {
        linux::acquire(target, context).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target, context);
        Ok(None)
    }
}

/// Seal native acquisition and await bounded cleanup before normal process exit.
/// Disabled/unused fallback and non-Linux platforms perform no OS operations.
pub(crate) async fn shutdown() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::shutdown().await
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

#[cfg(all(test, not(target_os = "linux")))]
#[tokio::test]
async fn shutdown_on_unsupported_platform_is_a_noop() {
    shutdown().await.unwrap();
    shutdown().await.unwrap();
}
