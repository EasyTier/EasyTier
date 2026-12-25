//! Host-supplied policy deciding which tunnels may become peer connections.
//!
//! It runs before any EasyTier handshake, on both inbound and outbound
//! tunnels, so a deployment can confine peers to a chosen transport set.
//! Without a policy every tunnel is admitted, preserving existing default
//! behaviour.

use crate::proto::common::TunnelInfo;

/// Which side opened the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelDirection {
    Inbound,
    Outbound,
}

/// Decides whether a tunnel may proceed to the peer handshake.
pub trait TunnelAdmissionPolicy: Send + Sync + 'static {
    /// Returns `Ok(())` to admit the tunnel or `Err` to reject it before any
    /// EasyTier peer handshake runs.
    fn admit(&self, info: Option<&TunnelInfo>, direction: TunnelDirection) -> anyhow::Result<()>;
}

/// Admits only tunnels whose `tunnel_type` matches one of the listed strings
/// exactly (case-sensitive).
///
/// Note that discovery-prefixed tunnel types (for example `"txt-custom"`) are
/// compared literally and must be listed explicitly if permitted.
#[derive(Debug, Clone)]
pub struct AllowedTunnelTypes {
    allowed: Vec<String>,
}

impl AllowedTunnelTypes {
    /// Constructs an admission policy permitting only the specified exact
    /// `tunnel_type` identifiers.
    pub fn new<I, S>(allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed: allowed.into_iter().map(Into::into).collect(),
        }
    }
}

impl TunnelAdmissionPolicy for AllowedTunnelTypes {
    fn admit(&self, info: Option<&TunnelInfo>, direction: TunnelDirection) -> anyhow::Result<()> {
        let tunnel_type = info.map(|info| info.tunnel_type.as_str()).unwrap_or("");
        if self.allowed.iter().any(|allowed| allowed == tunnel_type) {
            return Ok(());
        }
        anyhow::bail!("{direction:?} tunnel type {tunnel_type:?} is not admitted")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::TunnelInfo;

    fn info(tunnel_type: &str) -> TunnelInfo {
        TunnelInfo {
            tunnel_type: tunnel_type.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn allows_listed_tunnel_types_in_both_directions() {
        let policy = AllowedTunnelTypes::new(["iroh"]);
        for direction in [TunnelDirection::Inbound, TunnelDirection::Outbound] {
            assert!(policy.admit(Some(&info("iroh")), direction).is_ok());
        }
    }

    #[test]
    fn rejects_unlisted_tunnel_types() {
        let policy = AllowedTunnelTypes::new(["iroh"]);
        for tunnel_type in ["tcp", "udp", "ring", "quic", "IROH", ""] {
            let error = policy
                .admit(Some(&info(tunnel_type)), TunnelDirection::Inbound)
                .unwrap_err();
            assert!(error.to_string().contains("not admitted"), "{error}");
        }
    }

    #[test]
    fn rejects_tunnels_without_info() {
        let policy = AllowedTunnelTypes::new(["iroh"]);
        assert!(policy.admit(None, TunnelDirection::Outbound).is_err());
    }
}
