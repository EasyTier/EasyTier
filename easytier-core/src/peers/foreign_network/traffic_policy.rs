//! Per-network relay traffic accounting and enforcement for a shared node.
//!
//! A public (shared) node relays traffic for many foreign networks. This
//! module keeps, for every foreign network the node has served since start:
//!
//! * cumulative relayed bytes / packets and the bytes dropped by policy,
//! * a recent rate (averaged over a short sliding window) and the peak rate,
//! * the bytes relayed in the current quota period.
//!
//! On top of that accounting it enforces these restrictions:
//!
//! * a total rate limit shared by all foreign networks together, so relaying
//!   can never use more than a fixed share of the node's bandwidth,
//! * a manual per-network rate limit set by the operator at runtime,
//! * a manual ban (optionally time-limited) that disconnects the network and
//!   rejects its new connections,
//! * an automatic quota: when a network relays more than the configured bytes
//!   within one period it is throttled (or banned) until the period ends.
//!
//! Only relay *data* packets are rate limited; control traffic (routing, RPC)
//! is always counted but never throttled so that the network stays reachable
//! and manageable. A ban drops everything.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// 32-bit MIPS has no native 64-bit atomics; the shim falls back to a lock.
use atomic_shim::AtomicU64;
use dashmap::DashMap;
use easytier_proto::common::Flags;
use parking_lot::{Mutex, RwLock};

use crate::foundation::token_bucket::{BucketConfig, TokenBucket};
use crate::peers::whitelist::check_network_in_relay_whitelist;

/// How often the policy samples rates and evaluates quotas.
pub(crate) const POLICY_TICK_INTERVAL: Duration = Duration::from_secs(1);
/// Number of samples the reported rate is averaged over.
const RATE_WINDOW_SAMPLES: usize = 5;
const DEFAULT_QUOTA_PERIOD: Duration = Duration::from_secs(86_400);
const MIB: u64 = 1024 * 1024;

/// Quota settings derived from the node's flags. Re-read on every tick so a
/// runtime config change applies without restarting the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrafficQuotaSettings {
    /// Bytes a network may relay within one period; `None` disables quotas.
    pub quota_bytes: Option<u64>,
    pub period: Duration,
    /// Rate applied to a network that exceeded its quota; `None` bans it until
    /// the period ends instead.
    pub exceeded_bps: Option<u64>,
    /// Space/comma separated network name patterns (wildcards allowed) that
    /// are never served.
    pub blacklist: String,
    /// Configured rate shared by all foreign networks; `None` is unlimited.
    pub total_bps: Option<u64>,
}

impl Default for TrafficQuotaSettings {
    fn default() -> Self {
        Self {
            quota_bytes: None,
            period: DEFAULT_QUOTA_PERIOD,
            exceeded_bps: None,
            blacklist: String::new(),
            total_bps: None,
        }
    }
}

impl TrafficQuotaSettings {
    pub fn from_flags(flags: &Flags) -> Self {
        let quota_bytes = match flags.foreign_network_traffic_quota_mb {
            0 | u64::MAX => None,
            mb => Some(mb.saturating_mul(MIB)),
        };
        let period = match flags.foreign_network_quota_period_secs {
            0 => DEFAULT_QUOTA_PERIOD,
            secs => Duration::from_secs(secs),
        };
        let exceeded_bps = match flags.foreign_network_quota_exceeded_bps {
            0 | u64::MAX => None,
            bps => Some(bps),
        };
        let total_bps = match flags.foreign_relay_total_bps_limit {
            0 | u64::MAX => None,
            bps => Some(bps),
        };
        Self {
            quota_bytes,
            period,
            exceeded_bps,
            blacklist: flags.relay_network_blacklist.clone(),
            total_bps,
        }
    }

    pub fn is_blacklisted(&self, network_name: &str) -> bool {
        is_blacklisted(&self.blacklist, network_name)
    }
}

pub(crate) fn is_blacklisted(blacklist: &str, network_name: &str) -> bool {
    !blacklist.trim().is_empty()
        && check_network_in_relay_whitelist(blacklist, network_name).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BanSource {
    /// Set by the operator through the management API.
    Manual,
    /// Set automatically because the network exceeded its quota.
    Quota,
}

#[derive(Clone, Debug)]
pub(crate) struct BanInfo {
    pub source: BanSource,
    pub reason: String,
    /// `None` bans until explicitly lifted.
    pub until: Option<SystemTime>,
}

/// Point-in-time view of one network's accounting and restrictions.
#[derive(Clone, Debug, Default)]
pub struct NetworkTrafficSnapshot {
    pub network_name: String,
    /// Filled by the manager: whether peers of the network are connected.
    pub online: bool,
    pub peer_count: u32,
    pub relayed_bytes: u64,
    pub relayed_packets: u64,
    pub relayed_data_bytes: u64,
    pub dropped_bytes: u64,
    pub dropped_packets: u64,
    pub current_bps: u64,
    pub peak_bps: u64,
    pub period_bytes: u64,
    pub period_start_unix: i64,
    pub quota_bytes: Option<u64>,
    pub manual_limit_bps: Option<u64>,
    pub quota_limit_bps: Option<u64>,
    pub banned: bool,
    pub ban_by_quota: bool,
    pub ban_until_unix: Option<i64>,
    pub ban_reason: String,
    pub last_active_unix: i64,
}

struct ControlState {
    manual_limit_bps: Option<u64>,
    quota_limit_bps: Option<u64>,
    ban: Option<BanInfo>,
    period_start: SystemTime,
    last_activity: SystemTime,
    last_activity_total: u64,
}

struct RateSampler {
    samples: std::collections::VecDeque<(Instant, u64)>,
}

impl RateSampler {
    fn new() -> Self {
        Self {
            samples: std::collections::VecDeque::with_capacity(RATE_WINDOW_SAMPLES + 1),
        }
    }

    fn sample(&mut self, now: Instant, total: u64) -> u64 {
        self.samples.push_back((now, total));
        while self.samples.len() > RATE_WINDOW_SAMPLES + 1 {
            self.samples.pop_front();
        }
        let (first_at, first_total) = *self.samples.front().unwrap();
        let elapsed = now.saturating_duration_since(first_at).as_secs_f64();
        if elapsed <= 0.0 {
            return 0;
        }
        (total.saturating_sub(first_total) as f64 / elapsed) as u64
    }

    fn reset(&mut self) {
        self.samples.clear();
    }
}

/// Point-in-time view of the limit shared by all foreign networks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TotalRelaySnapshot {
    /// The limit in force; `None` is unlimited.
    pub limit_bps: Option<u64>,
    /// The limit from the node's config (`foreign_relay_total_bps_limit`).
    pub configured_bps: Option<u64>,
    /// Whether an operator override replaces the configured limit.
    pub overridden: bool,
    /// Sum of the current rate of every foreign network.
    pub current_bps: u64,
    /// Traffic dropped because the shared limit was exhausted.
    pub dropped_bytes: u64,
    pub dropped_packets: u64,
}

#[derive(Default)]
struct TotalLimitControl {
    configured_bps: Option<u64>,
    /// `Some(x)` replaces the configured limit with `x` until cleared.
    override_bps: Option<Option<u64>>,
    applied_bps: Option<u64>,
}

impl TotalLimitControl {
    fn effective(&self) -> Option<u64> {
        self.override_bps.unwrap_or(self.configured_bps)
    }
}

/// One token bucket shared by every foreign network: relay data of all of
/// them together never exceeds the limit.
#[derive(Default)]
pub(crate) struct TotalRelayLimit {
    limiter: RwLock<Option<Arc<TokenBucket>>>,
    control: Mutex<TotalLimitControl>,
    dropped_bytes: AtomicU64,
    dropped_packets: AtomicU64,
}

impl TotalRelayLimit {
    fn try_consume(&self, bytes: u64, packets: u64) -> bool {
        match self.limiter.read().as_ref() {
            Some(limiter) if !limiter.try_consume(bytes) => {
                self.dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
                self.dropped_packets.fetch_add(packets, Ordering::Relaxed);
                false
            }
            _ => true,
        }
    }

    /// Rebuilds the bucket only when the effective limit changed, so a
    /// steady config does not refill the bucket every tick.
    fn apply_locked(&self, control: &mut TotalLimitControl) {
        let effective = control.effective();
        if effective == control.applied_bps {
            return;
        }
        control.applied_bps = effective;
        *self.limiter.write() = effective
            .map(|bps| TokenBucket::new_from_cfg(BucketConfig::with_default_capacity(bps)));
    }

    /// Follows the node's config; called on every policy tick.
    pub fn set_configured(&self, bps: Option<u64>) {
        let mut control = self.control.lock();
        control.configured_bps = bps.filter(|bps| *bps > 0);
        self.apply_locked(&mut control);
    }

    /// Replaces the configured limit at runtime: `Some(Some(bps))` limits,
    /// `Some(None)` removes the limit, `None` goes back to the config.
    pub fn set_override(&self, bps: Option<Option<u64>>) {
        let mut control = self.control.lock();
        control.override_bps = bps.map(|bps| bps.filter(|bps| *bps > 0));
        self.apply_locked(&mut control);
    }

    pub fn reset_counters(&self) {
        self.dropped_bytes.store(0, Ordering::Relaxed);
        self.dropped_packets.store(0, Ordering::Relaxed);
    }

    fn snapshot(&self, current_bps: u64) -> TotalRelaySnapshot {
        let control = self.control.lock();
        TotalRelaySnapshot {
            limit_bps: control.applied_bps,
            configured_bps: control.configured_bps,
            overridden: control.override_bps.is_some(),
            current_bps,
            dropped_bytes: self.dropped_bytes.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
        }
    }
}

/// The quota settings the packet path needs, shared by every foreign network
/// and kept in step with the config by the policy task. Reading them takes
/// one atomic load per packet instead of a lock.
pub(crate) struct QuotaGate {
    /// `u64::MAX` when quotas are off.
    quota_bytes: AtomicU64,
    /// `0` bans a network that exceeds its quota.
    exceeded_bps: AtomicU64,
    period_secs: AtomicU64,
}

impl Default for QuotaGate {
    fn default() -> Self {
        Self {
            quota_bytes: AtomicU64::new(u64::MAX),
            exceeded_bps: AtomicU64::new(0),
            period_secs: AtomicU64::new(DEFAULT_QUOTA_PERIOD.as_secs()),
        }
    }
}

impl QuotaGate {
    fn set(&self, settings: &TrafficQuotaSettings) {
        self.exceeded_bps
            .store(settings.exceeded_bps.unwrap_or(0), Ordering::Relaxed);
        self.period_secs
            .store(settings.period.as_secs(), Ordering::Relaxed);
        self.quota_bytes
            .store(settings.quota_bytes.unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn quota_bytes(&self) -> u64 {
        self.quota_bytes.load(Ordering::Relaxed)
    }

    fn exceeded_bps(&self) -> Option<u64> {
        Some(self.exceeded_bps.load(Ordering::Relaxed)).filter(|bps| *bps > 0)
    }

    fn period(&self) -> Duration {
        Duration::from_secs(self.period_secs.load(Ordering::Relaxed))
    }
}

/// Accounting and restrictions of one foreign network.
pub(crate) struct NetworkTrafficState {
    relayed_bytes: AtomicU64,
    relayed_packets: AtomicU64,
    relayed_data_bytes: AtomicU64,
    dropped_bytes: AtomicU64,
    dropped_packets: AtomicU64,
    period_bytes: AtomicU64,
    current_bps: AtomicU64,
    peak_bps: AtomicU64,
    banned: AtomicBool,
    limiter: RwLock<Option<Arc<TokenBucket>>>,
    /// The limit shared with every other foreign network.
    total: Arc<TotalRelayLimit>,
    quota: Arc<QuotaGate>,
    /// Set when the packet path bans the network for its quota; the next
    /// tick disconnects its peers.
    quota_ban_pending: AtomicBool,
    control: Mutex<ControlState>,
    rate: Mutex<RateSampler>,
}

/// What a tick decided for one network.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TickOutcome {
    /// The network became banned during this tick and its peers must be
    /// disconnected.
    pub newly_banned: bool,
}

fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn effective_limit(control: &ControlState) -> Option<u64> {
    match (control.manual_limit_bps, control.quota_limit_bps) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl NetworkTrafficState {
    fn new(now: SystemTime, total: Arc<TotalRelayLimit>, quota: Arc<QuotaGate>) -> Self {
        Self {
            total,
            quota,
            quota_ban_pending: AtomicBool::new(false),
            relayed_bytes: AtomicU64::new(0),
            relayed_packets: AtomicU64::new(0),
            relayed_data_bytes: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            period_bytes: AtomicU64::new(0),
            current_bps: AtomicU64::new(0),
            peak_bps: AtomicU64::new(0),
            banned: AtomicBool::new(false),
            limiter: RwLock::new(None),
            control: Mutex::new(ControlState {
                manual_limit_bps: None,
                quota_limit_bps: None,
                ban: None,
                period_start: now,
                last_activity: now,
                last_activity_total: 0,
            }),
            rate: Mutex::new(RateSampler::new()),
        }
    }

    pub fn is_banned(&self) -> bool {
        self.banned.load(Ordering::Acquire)
    }

    /// Accounts a relayed batch and decides whether it may pass.
    ///
    /// `is_data` marks relay data, the only kind subject to rate limits.
    pub fn admit(&self, bytes: u64, packets: u64, is_data: bool) -> bool {
        if self.is_banned() {
            self.record_drop(bytes, packets);
            return false;
        }
        if is_data
            && let Some(limiter) = self.limiter.read().as_ref()
            && !limiter.try_consume(bytes)
        {
            self.record_drop(bytes, packets);
            return false;
        }
        // The shared limit comes last: a packet this network's own limit
        // drops must not use up the budget of the other networks.
        if is_data && !self.total.try_consume(bytes, packets) {
            self.record_drop(bytes, packets);
            return false;
        }
        self.relayed_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.relayed_packets.fetch_add(packets, Ordering::Relaxed);
        let before = self.period_bytes.fetch_add(bytes, Ordering::Relaxed);
        if is_data {
            self.relayed_data_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        // Only the packet that takes the network over its quota gets here,
        // once per period, so the quota applies right away rather than at
        // the next tick.
        let quota = self.quota.quota_bytes();
        if before < quota && before.saturating_add(bytes) >= quota {
            self.quota_reached(quota);
        }
        true
    }

    fn quota_reached(&self, quota: u64) {
        let mut control = self.control.lock();
        if self.apply_quota_locked(
            &mut control,
            quota,
            self.quota.period(),
            self.quota.exceeded_bps(),
        ) {
            self.quota_ban_pending.store(true, Ordering::Release);
        }
    }

    /// Throttles or bans a network that used up its quota. Returns whether
    /// the network became banned.
    fn apply_quota_locked(
        &self,
        control: &mut ControlState,
        quota: u64,
        period: Duration,
        exceeded_bps: Option<u64>,
    ) -> bool {
        match exceeded_bps {
            Some(bps) if control.quota_limit_bps != Some(bps) => {
                control.quota_limit_bps = Some(bps);
                self.rebuild_limiter(control);
                false
            }
            Some(_) => false,
            None if control.ban.is_none() => {
                let until = control.period_start + period;
                self.set_ban_locked(
                    control,
                    Some(BanInfo {
                        source: BanSource::Quota,
                        reason: format!(
                            "relay quota of {} MiB per {}s exceeded",
                            quota / MIB,
                            period.as_secs()
                        ),
                        until: Some(until),
                    }),
                );
                true
            }
            None => false,
        }
    }

    pub fn record_drop(&self, bytes: u64, packets: u64) {
        self.dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.dropped_packets.fetch_add(packets, Ordering::Relaxed);
    }

    fn rebuild_limiter(&self, control: &ControlState) {
        let limiter = effective_limit(control)
            .map(|bps| TokenBucket::new_from_cfg(BucketConfig::with_default_capacity(bps)));
        *self.limiter.write() = limiter;
    }

    fn set_ban_locked(&self, control: &mut ControlState, ban: Option<BanInfo>) {
        self.banned.store(ban.is_some(), Ordering::Release);
        control.ban = ban;
    }

    pub fn set_manual_limit(&self, bps: Option<u64>) {
        let mut control = self.control.lock();
        control.manual_limit_bps = bps.filter(|bps| *bps > 0);
        self.rebuild_limiter(&control);
    }

    pub fn ban(&self, ban: BanInfo) {
        let mut control = self.control.lock();
        self.set_ban_locked(&mut control, Some(ban));
    }

    /// Lifts any ban. A quota throttle stays until the period ends.
    pub fn unban(&self) -> bool {
        let mut control = self.control.lock();
        let was_banned = control.ban.is_some();
        self.set_ban_locked(&mut control, None);
        was_banned
    }

    /// Starts a new quota period and clears every automatic restriction.
    fn reset_period_locked(&self, control: &mut ControlState, now: SystemTime) {
        control.period_start = now;
        self.period_bytes.store(0, Ordering::Relaxed);
        if control.quota_limit_bps.take().is_some() {
            self.rebuild_limiter(control);
        }
        if control
            .ban
            .as_ref()
            .is_some_and(|ban| ban.source == BanSource::Quota)
        {
            self.set_ban_locked(control, None);
        }
    }

    /// Clears the cumulative counters and starts a new quota period.
    pub fn reset_counters(&self, now: SystemTime) {
        let mut control = self.control.lock();
        for counter in [
            &self.relayed_bytes,
            &self.relayed_packets,
            &self.relayed_data_bytes,
            &self.dropped_bytes,
            &self.dropped_packets,
            &self.current_bps,
            &self.peak_bps,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        control.last_activity_total = 0;
        self.rate.lock().reset();
        self.reset_period_locked(&mut control, now);
    }

    fn has_operator_state(&self) -> bool {
        let control = self.control.lock();
        control.manual_limit_bps.is_some()
            || control
                .ban
                .as_ref()
                .is_some_and(|ban| ban.source == BanSource::Manual)
    }

    fn last_activity(&self) -> SystemTime {
        self.control.lock().last_activity
    }

    pub fn tick(
        &self,
        now: Instant,
        now_sys: SystemTime,
        settings: &TrafficQuotaSettings,
    ) -> TickOutcome {
        let total = self.relayed_bytes.load(Ordering::Relaxed);
        let bps = self.rate.lock().sample(now, total);
        self.current_bps.store(bps, Ordering::Relaxed);
        // Only the policy task updates the peak, so load + store cannot race
        // with another writer (atomic_shim has no fetch_max).
        if bps > self.peak_bps.load(Ordering::Relaxed) {
            self.peak_bps.store(bps, Ordering::Relaxed);
        }

        let mut outcome = TickOutcome::default();
        let mut control = self.control.lock();
        if total != control.last_activity_total {
            control.last_activity_total = total;
            control.last_activity = now_sys;
        }

        // A time-limited ban expires on its own.
        if control
            .ban
            .as_ref()
            .and_then(|ban| ban.until)
            .is_some_and(|until| until <= now_sys)
        {
            self.set_ban_locked(&mut control, None);
        }

        // Period rollover lifts quota restrictions.
        let period_end = control.period_start + settings.period;
        if period_end <= now_sys {
            self.reset_period_locked(&mut control, now_sys);
        }

        // The packet path applies a quota the moment it is reached; this
        // catches what it can't see, such as a quota lowered at runtime below
        // what the network already used.
        if let Some(quota) = settings.quota_bytes
            && self.period_bytes.load(Ordering::Relaxed) >= quota
        {
            if self.apply_quota_locked(&mut control, quota, settings.period, settings.exceeded_bps)
            {
                outcome.newly_banned = true;
            }
        } else if control.quota_limit_bps.is_some() {
            // Under quota again: the quota was raised, disabled or reset.
            control.quota_limit_bps = None;
            self.rebuild_limiter(&control);
        }

        // A ban the packet path set still needs its peers disconnected,
        // unless the period rolled over and lifted it in the meantime.
        if self.quota_ban_pending.swap(false, Ordering::AcqRel) && control.ban.is_some() {
            outcome.newly_banned = true;
        }

        outcome
    }

    pub fn snapshot(
        &self,
        network_name: &str,
        settings: &TrafficQuotaSettings,
    ) -> NetworkTrafficSnapshot {
        let control = self.control.lock();
        NetworkTrafficSnapshot {
            network_name: network_name.to_owned(),
            online: false,
            peer_count: 0,
            relayed_bytes: self.relayed_bytes.load(Ordering::Relaxed),
            relayed_packets: self.relayed_packets.load(Ordering::Relaxed),
            relayed_data_bytes: self.relayed_data_bytes.load(Ordering::Relaxed),
            dropped_bytes: self.dropped_bytes.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            current_bps: self.current_bps.load(Ordering::Relaxed),
            peak_bps: self.peak_bps.load(Ordering::Relaxed),
            period_bytes: self.period_bytes.load(Ordering::Relaxed),
            period_start_unix: unix_secs(control.period_start),
            quota_bytes: settings.quota_bytes,
            manual_limit_bps: control.manual_limit_bps,
            quota_limit_bps: control.quota_limit_bps,
            banned: control.ban.is_some(),
            ban_by_quota: control
                .ban
                .as_ref()
                .is_some_and(|ban| ban.source == BanSource::Quota),
            ban_until_unix: control
                .ban
                .as_ref()
                .and_then(|ban| ban.until)
                .map(unix_secs),
            ban_reason: control
                .ban
                .as_ref()
                .map(|ban| ban.reason.clone())
                .unwrap_or_default(),
            last_active_unix: unix_secs(control.last_activity),
        }
    }
}

/// Registry of every foreign network's traffic state on this node.
#[derive(Default)]
pub(crate) struct ForeignNetworkTrafficPolicy {
    networks: DashMap<String, Arc<NetworkTrafficState>>,
    total: Arc<TotalRelayLimit>,
    quota: Arc<QuotaGate>,
}

impl ForeignNetworkTrafficPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the policy with the shared limit already applied, so traffic
    /// is limited from the first packet instead of from the first tick.
    pub fn with_settings(settings: &TrafficQuotaSettings) -> Self {
        let policy = Self::new();
        policy.total.set_configured(settings.total_bps);
        policy.quota.set(settings);
        policy
    }

    /// The state of `network_name`, created on first use.
    pub fn state(&self, network_name: &str) -> Arc<NetworkTrafficState> {
        if let Some(state) = self.networks.get(network_name) {
            return state.clone();
        }
        self.networks
            .entry(network_name.to_owned())
            .or_insert_with(|| {
                Arc::new(NetworkTrafficState::new(
                    SystemTime::now(),
                    self.total.clone(),
                    self.quota.clone(),
                ))
            })
            .clone()
    }

    /// See [`TotalRelayLimit::set_override`].
    pub fn set_total_limit_override(&self, bps: Option<Option<u64>>) {
        self.total.set_override(bps);
    }

    pub fn total_snapshot(&self) -> TotalRelaySnapshot {
        let current_bps = self
            .networks
            .iter()
            .map(|item| item.value().current_bps.load(Ordering::Relaxed))
            .fold(0u64, u64::saturating_add);
        self.total.snapshot(current_bps)
    }

    pub fn get(&self, network_name: &str) -> Option<Arc<NetworkTrafficState>> {
        self.networks.get(network_name).map(|v| v.clone())
    }

    pub fn is_banned(&self, network_name: &str) -> bool {
        self.networks
            .get(network_name)
            .is_some_and(|state| state.is_banned())
    }

    /// Samples rates and evaluates quotas. Returns the networks that became
    /// banned and must be disconnected.
    pub fn tick(&self, settings: &TrafficQuotaSettings) -> Vec<String> {
        self.total.set_configured(settings.total_bps);
        self.quota.set(settings);
        let now = Instant::now();
        let now_sys = SystemTime::now();
        let mut newly_banned = Vec::new();
        for item in self.networks.iter() {
            if item.value().tick(now, now_sys, settings).newly_banned {
                newly_banned.push(item.key().clone());
            }
        }
        newly_banned
    }

    /// Resets the counters of every network. Returns how many were reset.
    pub fn reset_all(&self, now: SystemTime) -> usize {
        self.total.reset_counters();
        let mut count = 0;
        for item in self.networks.iter() {
            item.value().reset_counters(now);
            count += 1;
        }
        count
    }

    /// Forgets networks that nobody references, that carry no operator
    /// setting and that stayed idle for longer than `idle`.
    pub fn prune(&self, idle: Duration) {
        let now = SystemTime::now();
        self.networks.retain(|_, state| {
            Arc::strong_count(state) > 1
                || state.is_banned()
                || state.has_operator_state()
                || now
                    .duration_since(state.last_activity())
                    .is_ok_and(|elapsed| elapsed < idle)
        });
        crate::peers::util::shrink_dashmap(&self.networks, None);
    }

    pub fn snapshots(&self, settings: &TrafficQuotaSettings) -> Vec<NetworkTrafficSnapshot> {
        let mut ret = self
            .networks
            .iter()
            .map(|item| item.value().snapshot(item.key(), settings))
            .collect::<Vec<_>>();
        ret.sort_by(|a, b| {
            b.current_bps
                .cmp(&a.current_bps)
                .then(b.period_bytes.cmp(&a.period_bytes))
                .then(a.network_name.cmp(&b.network_name))
        });
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quota_settings(quota_mb: u64, exceeded_bps: Option<u64>) -> TrafficQuotaSettings {
        TrafficQuotaSettings {
            quota_bytes: Some(quota_mb * MIB),
            period: Duration::from_secs(3600),
            exceeded_bps,
            blacklist: String::new(),
            total_bps: None,
        }
    }

    impl NetworkTrafficState {
        /// A network that shares its total limit with nobody.
        fn standalone(now: SystemTime) -> Self {
            Self::new(now, Arc::default(), Arc::default())
        }

        /// A standalone network whose packet path enforces `settings`.
        fn with_quota(now: SystemTime, settings: &TrafficQuotaSettings) -> Self {
            let quota = Arc::new(QuotaGate::default());
            quota.set(settings);
            Self::new(now, Arc::default(), quota)
        }
    }

    #[test]
    fn admit_counts_relayed_and_dropped_traffic() {
        let state = NetworkTrafficState::standalone(SystemTime::now());
        assert!(state.admit(100, 1, true));
        assert!(state.admit(50, 2, false));
        let snap = state.snapshot("n", &TrafficQuotaSettings::default());
        assert_eq!(snap.relayed_bytes, 150);
        assert_eq!(snap.relayed_packets, 3);
        assert_eq!(snap.relayed_data_bytes, 100);
        assert_eq!(snap.period_bytes, 150);

        state.ban(BanInfo {
            source: BanSource::Manual,
            reason: "test".into(),
            until: None,
        });
        assert!(!state.admit(10, 1, false));
        let snap = state.snapshot("n", &TrafficQuotaSettings::default());
        assert_eq!(snap.dropped_bytes, 10);
        assert!(snap.banned);
        assert!(state.unban());
        assert!(state.admit(10, 1, false));
    }

    #[test]
    fn manual_limit_throttles_only_data() {
        let state = NetworkTrafficState::standalone(SystemTime::now());
        state.set_manual_limit(Some(10_000));
        // The bucket starts full with one second worth of tokens.
        assert!(state.admit(10_000, 1, true));
        assert!(!state.admit(10_000, 1, true));
        // Control traffic is never throttled.
        assert!(state.admit(10_000, 1, false));
        state.set_manual_limit(None);
        assert!(state.admit(10_000, 1, true));
    }

    #[test]
    fn quota_exceeded_bans_until_period_end() {
        let start = SystemTime::now();
        let state = NetworkTrafficState::standalone(start);
        let settings = quota_settings(1, None);
        assert!(state.admit(MIB, 1, true));
        let now = Instant::now();
        let outcome = state.tick(now, start + Duration::from_secs(1), &settings);
        assert!(outcome.newly_banned);
        assert!(state.is_banned());
        // Already banned: not reported twice.
        let outcome = state.tick(now, start + Duration::from_secs(2), &settings);
        assert!(!outcome.newly_banned);
        // The next period lifts the automatic ban.
        state.tick(now, start + Duration::from_secs(3601), &settings);
        assert!(!state.is_banned());
        assert_eq!(state.snapshot("n", &settings).period_bytes, 0);
    }

    #[test]
    fn quota_exceeded_throttles_when_rate_configured() {
        let start = SystemTime::now();
        let state = NetworkTrafficState::standalone(start);
        let settings = quota_settings(1, Some(10_000));
        assert!(state.admit(MIB, 1, true));
        let now = Instant::now();
        assert!(!state.tick(now, start, &settings).newly_banned);
        assert!(!state.is_banned());
        assert_eq!(state.snapshot("n", &settings).quota_limit_bps, Some(10_000));
        assert!(state.admit(10_000, 1, true));
        assert!(!state.admit(10_000, 1, true));
        state.tick(now, start + Duration::from_secs(3601), &settings);
        assert_eq!(state.snapshot("n", &settings).quota_limit_bps, None);
        assert!(state.admit(10_000, 1, true));
    }

    #[test]
    fn quota_ban_applies_on_the_packet_that_reaches_it() {
        let start = SystemTime::now();
        let settings = quota_settings(1, None);
        let state = NetworkTrafficState::with_quota(start, &settings);
        assert!(state.admit(MIB - 100, 1, true));
        assert!(!state.is_banned());
        // The packet that reaches the quota passes; the next one doesn't.
        assert!(state.admit(100, 1, true));
        assert!(state.is_banned());
        assert!(!state.admit(1, 1, false));
        let snap = state.snapshot("n", &settings);
        assert_eq!(snap.period_bytes, MIB);
        assert!(snap.ban_by_quota);
        assert_eq!(
            snap.ban_until_unix,
            Some(unix_secs(start + Duration::from_secs(3600)))
        );
        // The next tick disconnects the peers, once.
        let now = Instant::now();
        assert!(
            state
                .tick(now, start + Duration::from_secs(1), &settings)
                .newly_banned
        );
        assert!(
            !state
                .tick(now, start + Duration::from_secs(2), &settings)
                .newly_banned
        );
    }

    #[test]
    fn quota_throttle_applies_on_the_packet_that_reaches_it() {
        let start = SystemTime::now();
        let settings = quota_settings(1, Some(10_000));
        let state = NetworkTrafficState::with_quota(start, &settings);
        assert!(state.admit(MIB, 1, true));
        assert_eq!(state.snapshot("n", &settings).quota_limit_bps, Some(10_000));
        assert!(state.admit(10_000, 1, true));
        assert!(!state.admit(10_000, 1, true));
        assert!(!state.is_banned());
        assert!(!state.tick(Instant::now(), start, &settings).newly_banned);
    }

    #[test]
    fn pending_quota_ban_is_dropped_when_the_period_rolls_over() {
        let start = SystemTime::now();
        let settings = quota_settings(1, None);
        let state = NetworkTrafficState::with_quota(start, &settings);
        assert!(state.admit(MIB, 1, true));
        assert!(state.is_banned());
        // The period ended before the policy task ran: nothing to disconnect.
        let outcome = state.tick(Instant::now(), start + Duration::from_secs(3601), &settings);
        assert!(!outcome.newly_banned);
        assert!(!state.is_banned());
    }

    #[test]
    fn manual_ban_expires() {
        let start = SystemTime::now();
        let state = NetworkTrafficState::standalone(start);
        state.ban(BanInfo {
            source: BanSource::Manual,
            reason: String::new(),
            until: Some(start + Duration::from_secs(10)),
        });
        let settings = TrafficQuotaSettings::default();
        state.tick(Instant::now(), start + Duration::from_secs(5), &settings);
        assert!(state.is_banned());
        state.tick(Instant::now(), start + Duration::from_secs(11), &settings);
        assert!(!state.is_banned());
    }

    #[test]
    fn rate_is_averaged_over_window() {
        let mut sampler = RateSampler::new();
        let t0 = Instant::now();
        assert_eq!(sampler.sample(t0, 0), 0);
        assert_eq!(sampler.sample(t0 + Duration::from_secs(1), 1000), 1000);
        assert_eq!(sampler.sample(t0 + Duration::from_secs(2), 3000), 1500);
    }

    #[test]
    fn blacklist_matches_wildcards() {
        assert!(!is_blacklisted("", "abc"));
        assert!(is_blacklisted("abc bad*", "badnet"));
        assert!(is_blacklisted("abc,bad*", "abc"));
        assert!(!is_blacklisted("abc bad*", "good"));
    }

    fn total_settings(total_bps: Option<u64>) -> TrafficQuotaSettings {
        TrafficQuotaSettings {
            total_bps,
            ..Default::default()
        }
    }

    #[test]
    fn total_limit_is_shared_by_all_networks() {
        let policy = ForeignNetworkTrafficPolicy::with_settings(&total_settings(Some(10_000)));
        let a = policy.state("a");
        let b = policy.state("b");
        // One second worth of budget for both networks together.
        assert!(a.admit(6_000, 1, true));
        assert!(b.admit(4_000, 1, true));
        assert!(!b.admit(4_000, 1, true));
        assert!(!a.admit(4_000, 1, true));
        // Control traffic is never throttled by the shared limit either.
        assert!(a.admit(4_000, 1, false));

        let total = policy.total_snapshot();
        assert_eq!(total.limit_bps, Some(10_000));
        assert_eq!(total.dropped_bytes, 8_000);
        assert_eq!(total.dropped_packets, 2);
        // The drops are also charged to the network that sent them.
        assert_eq!(
            b.snapshot("b", &TrafficQuotaSettings::default())
                .dropped_bytes,
            4_000
        );
    }

    #[test]
    fn per_network_drop_does_not_spend_shared_budget() {
        let policy = ForeignNetworkTrafficPolicy::with_settings(&total_settings(Some(10_000)));
        let greedy = policy.state("greedy");
        greedy.set_manual_limit(Some(10_000));
        assert!(greedy.admit(5_000, 1, true));
        assert!(greedy.admit(5_000, 1, true));
        // Its own limit is exhausted: these must not reach the shared bucket.
        for _ in 0..5 {
            assert!(!greedy.admit(5_000, 1, true));
        }
        assert_eq!(policy.total_snapshot().dropped_bytes, 0);
    }

    #[test]
    fn total_limit_follows_config_and_override() {
        let policy = ForeignNetworkTrafficPolicy::new();
        let net = policy.state("n");
        assert_eq!(policy.total_snapshot().limit_bps, None);

        // A config change applies on the next tick.
        policy.tick(&total_settings(Some(10_000)));
        let total = policy.total_snapshot();
        assert_eq!(total.limit_bps, Some(10_000));
        assert_eq!(total.configured_bps, Some(10_000));
        assert!(!total.overridden);
        assert!(net.admit(10_000, 1, true));
        assert!(!net.admit(10_000, 1, true));

        // A steady config does not refill the bucket on every tick.
        policy.tick(&total_settings(Some(10_000)));
        assert!(!net.admit(10_000, 1, true));

        // An operator override wins over the config, even across ticks.
        policy.set_total_limit_override(Some(None));
        policy.tick(&total_settings(Some(10_000)));
        let total = policy.total_snapshot();
        assert_eq!(total.limit_bps, None);
        assert!(total.overridden);
        assert!(net.admit(1_000_000, 1, true));

        policy.set_total_limit_override(Some(Some(20_000)));
        assert_eq!(policy.total_snapshot().limit_bps, Some(20_000));

        // Clearing the override goes back to the config.
        policy.set_total_limit_override(None);
        let total = policy.total_snapshot();
        assert_eq!(total.limit_bps, Some(10_000));
        assert!(!total.overridden);

        policy.tick(&total_settings(None));
        assert_eq!(policy.total_snapshot().limit_bps, None);
    }

    #[test]
    fn total_snapshot_sums_network_rates() {
        let policy = ForeignNetworkTrafficPolicy::new();
        policy
            .state("a")
            .current_bps
            .store(1_000, Ordering::Relaxed);
        policy
            .state("b")
            .current_bps
            .store(2_500, Ordering::Relaxed);
        assert_eq!(policy.total_snapshot().current_bps, 3_500);
    }

    #[test]
    fn total_limit_flag_zero_or_max_is_unlimited() {
        let total_bps = |limit: u64| {
            let flags = Flags {
                foreign_relay_total_bps_limit: limit,
                ..Default::default()
            };
            TrafficQuotaSettings::from_flags(&flags).total_bps
        };
        assert_eq!(total_bps(0), None);
        assert_eq!(total_bps(u64::MAX), None);
        assert_eq!(total_bps(6_250_000), Some(6_250_000));
    }

    #[test]
    fn policy_prune_keeps_referenced_and_operator_state() {
        let policy = ForeignNetworkTrafficPolicy::new();
        let held = policy.state("held");
        policy.state("idle");
        policy.state("limited").set_manual_limit(Some(1));
        policy.prune(Duration::ZERO);
        assert!(policy.get("held").is_some());
        assert!(policy.get("limited").is_some());
        assert!(policy.get("idle").is_none());
        drop(held);
    }
}
