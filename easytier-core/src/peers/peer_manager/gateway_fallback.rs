//! Eligibility is local policy; advertised candidate addresses are not authority
//! to change routing. The existing handshake still verifies both identity and key.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

impl PeerManagerCore {
    pub(crate) async fn gateway_fallback_authorized(
        &self,
        expected_peer: PeerId,
        target: Ipv4Addr,
        requested_url: &Url,
    ) -> bool {
        let flags = self.context.flags();
        if flags.disable_p2p
            || expected_peer == self.my_peer_id
            || !target.is_private()
            || !self.context.secure_mode().is_some_and(|mode| mode.enabled)
            || self.context.is_ip_in_same_network(&IpAddr::V4(target))
        {
            return false;
        }
        let Some(allowed) = crate::connectivity::gateway_fallback::policy::parse_targets(
            &flags.gateway_fallback_targets,
        )
        .ok()
        .and_then(|targets| targets.into_iter().find(|entry| entry.ip == target)) else {
            return false;
        };
        // Do not send the native recovery path to any known overlay address.
        if self
            .get_route()
            .get_peer_id_by_ipv4(&target)
            .await
            .is_some()
        {
            return false;
        }
        let Some(info) = self.peers.get_route_peer_info(expected_peer).await else {
            return false;
        };
        let features = info.feature_flag.as_ref();
        if info.peer_id != expected_peer
            || info.noise_static_pubkey.as_slice() != allowed.public_key
            || features.is_some_and(|flags| flags.is_public_server)
            || (features.is_some_and(|flags| flags.is_credential_peer)
                && !self
                    .context
                    .is_credential_trusted(&allowed.public_key, self.network_name()))
        {
            return false;
        }
        let mut resolved = requested_url.clone();
        if resolved.set_ip_host(IpAddr::V4(target)).is_err() {
            return false;
        }
        let metadata = crate::proto::common::TunnelInfo {
            remote_addr: Some(requested_url.clone().into()),
            resolved_remote_addr: Some(resolved.into()),
            ..Default::default()
        };
        self.context
            .pinned_remote_static_pubkey(Some(&metadata))
            .and_then(|key| STANDARD.decode(key).ok())
            .is_some_and(|key| key == allowed.public_key)
    }
}
