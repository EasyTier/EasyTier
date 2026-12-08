use crate::{config::P2pPolicyFlags, proto::common::PeerFeatureFlag};

#[derive(Debug)]
pub struct BackOff {
    backoffs_ms: Vec<u64>,
    current_idx: usize,
}

impl BackOff {
    pub fn new(backoffs_ms: Vec<u64>) -> Self {
        Self {
            backoffs_ms,
            current_idx: 0,
        }
    }

    pub fn next_backoff(&mut self) -> u64 {
        let backoff = self.backoffs_ms[self.current_idx];
        self.current_idx = (self.current_idx + 1).min(self.backoffs_ms.len() - 1);
        backoff
    }

    pub fn rollback(&mut self) {
        self.current_idx = self.current_idx.saturating_sub(1);
    }

    pub async fn sleep_for_next_backoff(&mut self) {
        let backoff = self.next_backoff();
        if backoff > 0 {
            crate::foundation::time::sleep(crate::foundation::time::Duration::from_millis(backoff))
                .await;
        }
    }
}

/// The zones a node lists, where an empty list means the default `main` zone.
fn zones(list: &str) -> Vec<&str> {
    let zones: Vec<_> = list.split([',', ' ']).filter(|z| !z.is_empty()).collect();
    if zones.is_empty() {
        vec!["main"]
    } else {
        zones
    }
}

pub fn share_p2p_zone(a: &str, b: &str) -> bool {
    zones(a).iter().any(|zone| zones(b).contains(zone))
}

/// Whether to start automatic P2P with a peer, given the flags it advertises.
pub fn should_p2p_with_peer(
    policy: &P2pPolicyFlags,
    peer: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    has_recent_traffic: bool,
) -> bool {
    let peer = peer.cloned().unwrap_or_default();
    (allow_public_server || !peer.is_public_server)
        && (!policy.disable_p2p || peer.need_p2p)
        && (!peer.disable_p2p || policy.need_p2p)
        && (!policy.lazy_p2p || peer.need_p2p || has_recent_traffic)
        && share_p2p_zone(&policy.p2p_zones, &peer.p2p_zones)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_saturates_and_can_rollback() {
        let mut backoff = BackOff::new(vec![10, 20]);

        assert_eq!(backoff.next_backoff(), 10);
        assert_eq!(backoff.next_backoff(), 20);
        assert_eq!(backoff.next_backoff(), 20);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 10);
    }

    #[test]
    fn p2p_policy_cases() {
        // Each side is a list of words: flags it sets, or `zones=` its zone list.
        let has = |words: &str, word: &str| words.split(' ').any(|w| w == word);
        let zones = |words: &str| {
            let zones = words.split(' ').find_map(|w| w.strip_prefix("zones="));
            zones.unwrap_or_default().to_owned()
        };
        for (local, peer, expected) in [
            ("", "", true),
            ("", "absent", true),
            ("lazy", "", false),
            ("lazy recent", "", true),
            ("lazy", "need", true),
            ("recent", "public", false),
            ("allow_public", "public", true),
            ("disable", "absent", false),
            ("disable", "", false),
            ("disable", "need", true),
            ("", "disable", false),
            ("need", "disable", true),
            ("disable need", "disable need", true),
            ("disable", "disable need", false),
            ("zones=cn,us", "zones=us", true),
            ("zones=cn,main", "", true),
            ("zones=,", "zones=main", true),
            ("zones=cn", "", false),
            ("zones=cn", "absent", false),
            ("zones=cn", "zones=us", false),
            ("zones=cn", "need zones=us", false),
        ] {
            let policy = P2pPolicyFlags {
                lazy_p2p: has(local, "lazy"),
                disable_p2p: has(local, "disable"),
                need_p2p: has(local, "need"),
                p2p_zones: zones(local),
                ..Default::default()
            };
            let flags = PeerFeatureFlag {
                is_public_server: has(peer, "public"),
                need_p2p: has(peer, "need"),
                disable_p2p: has(peer, "disable"),
                p2p_zones: zones(peer),
                ..Default::default()
            };
            let flags = (!has(peer, "absent")).then_some(flags);
            let (allow_public, recent) = (has(local, "allow_public"), has(local, "recent"));
            let got = should_p2p_with_peer(&policy, flags.as_ref(), allow_public, recent);
            assert_eq!(got, expected, "local {local:?}, peer {peer:?}");
        }
        assert!(share_p2p_zone("cn us", "us") && !share_p2p_zone("cn us", "main"));
    }
}
