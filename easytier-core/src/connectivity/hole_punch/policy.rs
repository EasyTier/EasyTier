use std::time::Duration;

use dashmap::DashMap;
use quanta::Instant;

use crate::{config::PeerId, proto::common::PeerFeatureFlag};

const DEFAULT_MIN_STABLE_DURATION: Duration = Duration::from_secs(60);
const FLAP_COOLDOWN_SECS: &[u64] = &[15, 30, 60, 120, 300, 600];
const STALE_ENTRY_TTL: Duration = Duration::from_secs(1800);

#[derive(Debug, Clone, Copy)]
struct PeerStabilityState {
    last_admitted_at: Instant,
    awaiting_stability: bool,
    short_lived_streak: u32,
    cooldown_until: Option<Instant>,
}

/// Tracks post-admission stability of hole-punched connections.
///
/// When a peer repeatedly establishes a direct tunnel (clearing the pre-admission
/// [`BackOff`]) but drops it before [`DEFAULT_MIN_STABLE_DURATION`], this tracker
/// applies an escalating cooldown before allowing the next hole-punch attempt.
#[derive(Debug)]
pub struct PunchStabilityTracker {
    entries: DashMap<PeerId, PeerStabilityState>,
    min_stable_duration: Duration,
    cooldowns_secs: &'static [u64],
}

impl Default for PunchStabilityTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PunchStabilityTracker {
    pub fn new() -> Self {
        Self::with_config(DEFAULT_MIN_STABLE_DURATION, FLAP_COOLDOWN_SECS)
    }

    pub fn with_config(min_stable_duration: Duration, cooldowns_secs: &'static [u64]) -> Self {
        Self {
            entries: DashMap::new(),
            min_stable_duration,
            cooldowns_secs,
        }
    }

    pub fn record_admitted(&self, peer_id: PeerId) {
        self.record_admitted_at(peer_id, Instant::now());
    }

    pub fn record_admitted_at(&self, peer_id: PeerId, now: Instant) {
        self.entries
            .entry(peer_id)
            .and_modify(|state| {
                state.last_admitted_at = now;
                state.awaiting_stability = true;
                state.cooldown_until = None;
            })
            .or_insert(PeerStabilityState {
                last_admitted_at: now,
                awaiting_stability: true,
                short_lived_streak: 0,
                cooldown_until: None,
            });
    }

    pub fn observe_peer_state(&self, peer_id: PeerId, has_direct_connection: bool) {
        self.observe_peer_state_at(peer_id, has_direct_connection, Instant::now());
    }

    pub fn observe_peer_state_at(
        &self,
        peer_id: PeerId,
        has_direct_connection: bool,
        now: Instant,
    ) {
        if has_direct_connection {
            let stabilized = self.entries.get(&peer_id).is_some_and(|state| {
                now.saturating_duration_since(state.last_admitted_at) >= self.min_stable_duration
            });
            if stabilized {
                self.entries.remove(&peer_id);
            }
            return;
        }

        let mut remove_entry = false;
        let mut warn_info: Option<(Duration, u32, u64)> = None;
        if let Some(mut state) = self.entries.get_mut(&peer_id)
            && state.awaiting_stability
        {
            state.awaiting_stability = false;
            let lifetime = now.saturating_duration_since(state.last_admitted_at);
            if lifetime < self.min_stable_duration && !self.cooldowns_secs.is_empty() {
                state.short_lived_streak = state.short_lived_streak.saturating_add(1);
                let idx = (state.short_lived_streak.saturating_sub(1) as usize)
                    .min(self.cooldowns_secs.len() - 1);
                let cooldown_sec = self.cooldowns_secs[idx];
                state.cooldown_until = Some(now + Duration::from_secs(cooldown_sec));
                warn_info = Some((lifetime, state.short_lived_streak, cooldown_sec));
            } else {
                remove_entry = true;
            }
        }

        if remove_entry {
            self.entries.remove(&peer_id);
        } else if let Some((lifetime, short_lived_streak, cooldown_sec)) = warn_info {
            tracing::warn!(
                peer_id,
                lifetime_secs = lifetime.as_secs(),
                short_lived_streak,
                cooldown_sec,
                "hole-punched connection dropped before stabilizing; backing off next attempt"
            );
        }
    }

    pub fn is_in_cooldown(&self, peer_id: PeerId) -> bool {
        self.is_in_cooldown_at(peer_id, Instant::now())
    }

    pub fn is_in_cooldown_at(&self, peer_id: PeerId, now: Instant) -> bool {
        self.entries
            .get(&peer_id)
            .is_some_and(|state| state.cooldown_until.is_some_and(|until| now < until))
    }

    pub fn cleanup(&self) {
        self.cleanup_at(Instant::now());
    }

    pub fn cleanup_at(&self, now: Instant) {
        self.entries.retain(|_, state| {
            state.cooldown_until.is_some_and(|until| now < until)
                || now.saturating_duration_since(state.last_admitted_at) < STALE_ENTRY_TTL
        });
    }
}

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
            flag.overlay_owner_peer_id.is_none()
                && (allow_public_server || !flag.is_public_server)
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
    fn overlay_peers_never_trigger_p2p() {
        let overlay = PeerFeatureFlag {
            overlay_owner_peer_id: Some(1),
            need_p2p: true,
            ..Default::default()
        };
        assert!(!should_try_p2p_with_peer(Some(&overlay), true, false, true));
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

    #[test]
    fn stability_tracker_escalates_and_caps_cooldown_on_short_lived_drops() {
        let tracker = PunchStabilityTracker::with_config(Duration::from_secs(60), &[15, 30, 60]);
        let t0 = Instant::now();
        let peer = 42;

        // 1st short-lived drop -> 15s cooldown
        tracker.record_admitted_at(peer, t0);
        tracker.observe_peer_state_at(peer, true, t0 + Duration::from_secs(1));
        assert!(!tracker.is_in_cooldown_at(peer, t0 + Duration::from_secs(1)));
        let d1 = t0 + Duration::from_secs(10);
        tracker.observe_peer_state_at(peer, false, d1);
        assert!(tracker.is_in_cooldown_at(peer, d1));
        assert!(tracker.is_in_cooldown_at(peer, d1 + Duration::from_secs(14)));
        assert!(!tracker.is_in_cooldown_at(peer, d1 + Duration::from_secs(15)));

        // 2nd short-lived drop -> 30s cooldown
        let a2 = d1 + Duration::from_secs(16);
        tracker.record_admitted_at(peer, a2);
        let d2 = a2 + Duration::from_secs(12);
        tracker.observe_peer_state_at(peer, false, d2);
        assert!(tracker.is_in_cooldown_at(peer, d2 + Duration::from_secs(29)));
        assert!(!tracker.is_in_cooldown_at(peer, d2 + Duration::from_secs(30)));

        // 3rd short-lived drop -> 60s cooldown
        let a3 = d2 + Duration::from_secs(31);
        tracker.record_admitted_at(peer, a3);
        let d3 = a3 + Duration::from_secs(8);
        tracker.observe_peer_state_at(peer, false, d3);
        assert!(tracker.is_in_cooldown_at(peer, d3 + Duration::from_secs(59)));
        assert!(!tracker.is_in_cooldown_at(peer, d3 + Duration::from_secs(60)));

        // 4th short-lived drop -> capped at 60s cooldown
        let a4 = d3 + Duration::from_secs(61);
        tracker.record_admitted_at(peer, a4);
        let d4 = a4 + Duration::from_secs(5);
        tracker.observe_peer_state_at(peer, false, d4);
        assert!(tracker.is_in_cooldown_at(peer, d4 + Duration::from_secs(59)));
        assert!(!tracker.is_in_cooldown_at(peer, d4 + Duration::from_secs(60)));
    }

    #[test]
    fn stability_tracker_resets_streak_after_stable_connection() {
        let tracker = PunchStabilityTracker::with_config(Duration::from_secs(60), &[15, 30]);
        let t0 = Instant::now();
        let peer = 7;

        // Build streak = 1
        tracker.record_admitted_at(peer, t0);
        tracker.observe_peer_state_at(peer, false, t0 + Duration::from_secs(10));
        assert!(tracker.is_in_cooldown_at(peer, t0 + Duration::from_secs(11)));

        // Reconnect and stay up >= 60s
        let a2 = t0 + Duration::from_secs(30);
        tracker.record_admitted_at(peer, a2);
        tracker.observe_peer_state_at(peer, true, a2 + Duration::from_secs(60));
        assert!(tracker.entries.is_empty());

        // Subsequent short-lived drop restarts at 15s (not 30s)
        let a3 = a2 + Duration::from_secs(70);
        tracker.record_admitted_at(peer, a3);
        let d3 = a3 + Duration::from_secs(5);
        tracker.observe_peer_state_at(peer, false, d3);
        assert!(tracker.is_in_cooldown_at(peer, d3 + Duration::from_secs(14)));
        assert!(!tracker.is_in_cooldown_at(peer, d3 + Duration::from_secs(15)));
    }

    #[test]
    fn stability_tracker_allows_immediate_repunch_after_long_lived_drop() {
        let tracker = PunchStabilityTracker::with_config(Duration::from_secs(60), &[15, 30]);
        let t0 = Instant::now();
        let peer = 99;

        tracker.record_admitted_at(peer, t0);
        tracker.observe_peer_state_at(peer, false, t0 + Duration::from_secs(60));
        assert!(!tracker.is_in_cooldown_at(peer, t0 + Duration::from_secs(60)));
        assert!(tracker.entries.is_empty());
    }

    #[test]
    fn stability_tracker_cleans_up_stale_entries() {
        let tracker = PunchStabilityTracker::with_config(Duration::from_secs(60), &[15, 30]);
        let t0 = Instant::now();
        let stale_peer = 1;
        let cooling_peer = 2;
        let departed_awaiting_peer = 3;
        let recent_peer = 4;

        tracker.record_admitted_at(stale_peer, t0);
        tracker.observe_peer_state_at(stale_peer, false, t0 + Duration::from_secs(5));

        tracker.record_admitted_at(cooling_peer, t0 + Duration::from_secs(1800));
        tracker.observe_peer_state_at(cooling_peer, false, t0 + Duration::from_secs(1805));

        tracker.record_admitted_at(departed_awaiting_peer, t0);
        tracker.record_admitted_at(recent_peer, t0 + Duration::from_secs(1800));

        let now = t0 + Duration::from_secs(1810);
        tracker.cleanup_at(now);

        assert!(!tracker.entries.contains_key(&stale_peer));
        assert!(tracker.entries.contains_key(&cooling_peer));
        assert!(!tracker.entries.contains_key(&departed_awaiting_peer));
        assert!(tracker.entries.contains_key(&recent_peer));
    }
}
