use crate::{
    config::{P2pPolicyFlags, peers::PeerPathMode},
    proto::common::PeerFeatureFlag,
};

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

pub fn should_try_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
) -> bool {
    feature_flag
        .map(|flag| {
            (allow_public_server || !flag.is_public_server)
                && (!local_disable_p2p || flag.need_p2p)
                && (!flag.disable_p2p || local_need_p2p)
        })
        .unwrap_or(!local_disable_p2p)
}

pub fn should_background_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    lazy_p2p: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
) -> bool {
    should_try_p2p_with_peer(
        feature_flag,
        allow_public_server,
        local_disable_p2p,
        local_need_p2p,
    ) && (!lazy_p2p || feature_flag.map(|flag| flag.need_p2p).unwrap_or(false))
}

pub(super) fn should_schedule_p2p(
    remote: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    flags: P2pPolicyFlags,
    mode: Option<PeerPathMode>,
    has_relay: bool,
    has_recent_traffic: impl FnOnce() -> bool,
) -> bool {
    match mode {
        Some(PeerPathMode::ForceRelay) => false,
        Some(PeerPathMode::PreferRelay) if has_relay => false,
        Some(PeerPathMode::PreferRelay | PeerPathMode::PreferP2p | PeerPathMode::ForceP2p) => {
            should_try_p2p_with_peer(remote, allow_public_server, false, false)
        }
        None => should_background_p2p_with_peer(
            remote,
            allow_public_server,
            flags.lazy_p2p && !has_recent_traffic(),
            flags.disable_p2p,
            flags.need_p2p,
        ),
    }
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
    fn lazy_background_p2p_requires_need_p2p() {
        let no_need_p2p = PeerFeatureFlag {
            need_p2p: false,
            ..Default::default()
        };
        let need_p2p = PeerFeatureFlag {
            need_p2p: true,
            ..Default::default()
        };

        assert!(should_background_p2p_with_peer(
            Some(&no_need_p2p),
            false,
            false,
            false,
            false
        ));
        assert!(!should_background_p2p_with_peer(
            Some(&no_need_p2p),
            false,
            true,
            false,
            false
        ));
        assert!(should_background_p2p_with_peer(
            Some(&need_p2p),
            false,
            true,
            false,
            false
        ));
    }

    #[test]
    fn lazy_p2p_allows_recent_traffic_without_need_p2p_flag() {
        let flags = P2pPolicyFlags {
            lazy_p2p: true,
            ..Default::default()
        };
        let peer = PeerFeatureFlag::default();
        let schedule =
            |active| should_schedule_p2p(Some(&peer), false, flags, None, false, || active);
        assert!(!schedule(false));
        assert!(schedule(true));
    }

    #[test]
    fn manual_modes_override_local_demand_but_respect_remote_restrictions() {
        use PeerPathMode::*;

        let flags = P2pPolicyFlags {
            disable_p2p: true,
            lazy_p2p: true,
            ..Default::default()
        };
        let schedule = |remote, mode, relay, recent| {
            should_schedule_p2p(Some(&remote), false, flags, Some(mode), relay, || recent)
        };
        let ordinary = PeerFeatureFlag::default();
        let disabled = PeerFeatureFlag {
            disable_p2p: true,
            ..ordinary
        };
        let demanding = PeerFeatureFlag {
            need_p2p: true,
            ..ordinary
        };
        for mode in [ForceP2p, PreferP2p, PreferRelay] {
            assert!(schedule(ordinary, mode, false, false));
            assert!(!schedule(disabled, mode, false, true));
        }
        assert!(!schedule(demanding, ForceRelay, false, true));
        assert!(!schedule(demanding, ForceRelay, true, true));
        assert!(!schedule(demanding, PreferRelay, true, true));
        assert!(schedule(ordinary, ForceP2p, true, false));
        assert!(schedule(ordinary, PreferP2p, true, false));
    }

    #[test]
    fn p2p_policy_respects_public_server_setting() {
        let public_server = PeerFeatureFlag {
            is_public_server: true,
            ..Default::default()
        };

        assert!(!should_try_p2p_with_peer(
            Some(&public_server),
            false,
            false,
            false
        ));
        assert!(should_try_p2p_with_peer(
            Some(&public_server),
            true,
            false,
            false
        ));
        assert!(!should_background_p2p_with_peer(
            Some(&public_server),
            false,
            false,
            false,
            false
        ));
        assert!(should_background_p2p_with_peer(
            Some(&public_server),
            true,
            false,
            false,
            false
        ));
    }

    #[test]
    fn disable_p2p_only_allows_need_p2p_exceptions() {
        let normal_peer = PeerFeatureFlag::default();
        let need_peer = PeerFeatureFlag {
            need_p2p: true,
            ..Default::default()
        };
        let disable_peer = PeerFeatureFlag {
            disable_p2p: true,
            ..Default::default()
        };
        let disable_need_peer = PeerFeatureFlag {
            disable_p2p: true,
            need_p2p: true,
            ..Default::default()
        };

        assert!(should_try_p2p_with_peer(
            Some(&normal_peer),
            false,
            false,
            false
        ));
        assert!(should_try_p2p_with_peer(None, false, false, false));
        assert!(!should_try_p2p_with_peer(None, false, true, false));
        assert!(!should_try_p2p_with_peer(
            Some(&normal_peer),
            false,
            true,
            false
        ));
        assert!(should_try_p2p_with_peer(
            Some(&need_peer),
            false,
            true,
            false
        ));
        assert!(!should_try_p2p_with_peer(
            Some(&disable_peer),
            false,
            false,
            false
        ));
        assert!(should_try_p2p_with_peer(
            Some(&disable_peer),
            false,
            false,
            true
        ));
        assert!(should_try_p2p_with_peer(
            Some(&disable_need_peer),
            false,
            true,
            true
        ));
        assert!(!should_try_p2p_with_peer(
            Some(&disable_need_peer),
            false,
            true,
            false
        ));
    }
}
