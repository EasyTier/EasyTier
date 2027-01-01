use super::*;
use crate::config::runtime::CoreRuntimeConfig;
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn context_with_gateway_pin(manual: Option<&str>) -> CorePeerContext {
    let mut snapshot = PeerRuntimeSnapshot::default();
    snapshot.flags.gateway_fallback_targets =
        format!("192.168.20.3={}", STANDARD.encode([7u8; 32]));
    snapshot.runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
        enabled: true,
        ..Default::default()
    });
    if let Some(key) = manual {
        snapshot.pinned_peers.push((
            "tcp://192.168.20.3:11010".parse().unwrap(),
            Some(key.into()),
        ));
    }
    CorePeerContext::new(
        CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(snapshot)),
        Arc::new(()),
        CorePeerContextAdapters {
            stun_info_source: Some(Arc::new(())),
            events: Arc::new(()),
            credential_storage: None,
        },
    )
}

fn info(remote: &str, resolved: Option<&str>) -> TunnelInfo {
    TunnelInfo {
        remote_addr: Some(crate::proto::common::Url { url: remote.into() }),
        resolved_remote_addr: resolved.map(|url| crate::proto::common::Url { url: url.into() }),
        ..Default::default()
    }
}

#[test]
fn gateway_pin_binds_the_actual_resolved_ipv4_not_an_advertised_hostname() {
    let context = context_with_gateway_pin(None);
    for metadata in [
        info("tcp://192.168.20.3:11010", None),
        info("tcp://peer.invalid:11010", Some("tcp://192.168.20.3:11010")),
    ] {
        assert_eq!(
            context.pinned_remote_static_pubkey(Some(&metadata)),
            Some(STANDARD.encode([7u8; 32])),
            "the authorized physical endpoint must stay key-pinned during admission"
        );
    }
    for metadata in [
        info("tcp://192.168.20.30:11010", None),
        info("tcp://192.168.20.3:11010", Some("tcp://192.168.20.4:11010")),
        info("tcp://peer.invalid:11010", None),
    ] {
        assert_eq!(
            context.pinned_remote_static_pubkey(Some(&metadata)),
            None,
            "pin must not match a prefix or unresolved hostname"
        );
    }
}

#[test]
fn gateway_pin_cannot_silently_override_an_existing_conflicting_pin() {
    let original = STANDARD.encode([8u8; 32]);
    let context = context_with_gateway_pin(Some(&original));
    let pin = context
        .pinned_remote_static_pubkey(Some(&info("tcp://192.168.20.3:11010", None)))
        .unwrap();
    assert!(
        STANDARD.decode(pin).is_err(),
        "conflicting independently configured pins must reject admission, not select either key"
    );
}
