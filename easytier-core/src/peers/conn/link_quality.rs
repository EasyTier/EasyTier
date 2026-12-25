use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(90);
const FRESHNESS: Duration = Duration::from_secs(6);
const MAX_SAMPLES: usize = 60;
const MIN_SAMPLES: usize = 5;
// Fortinet SD-WAN declares a member dead after 5 consecutive failed probes.
const DEAD_AFTER_FAILURES: usize = 5;
// One-sided 95% confidence, so a handful of lost probes cannot move the cost.
const WILSON_Z: f64 = 1.64;
// Loss up to this fraction costs nothing (Palo Alto's default loss threshold).
const LOSS_TOLERANCE: f64 = 0.01;
// RFC 9616 smoothing constant for RTT: weight of the previous value.
const RTT_SMOOTHING: f64 = 0.836;
pub(crate) const UNKNOWN_COST: i32 = 30_000;

#[derive(Debug)]
pub(crate) struct LinkQuality {
    sequence: u64,
    samples: VecDeque<(Instant, Option<u64>)>,
    smoothed_rtt_us: Option<f64>,
    published: i32,
    // Direction of the pending change (true = higher) and how many estimates in a row agree.
    candidate: Option<(bool, usize)>,
}

impl Default for LinkQuality {
    fn default() -> Self {
        Self {
            sequence: 0,
            samples: VecDeque::new(),
            smoothed_rtt_us: None,
            published: UNKNOWN_COST,
            candidate: None,
        }
    }
}

fn loss_lower_bound(failures: usize, total: usize) -> f64 {
    if failures == 0 {
        return 0.0;
    }
    let n = total as f64;
    let p = failures as f64 / n;
    let z2 = WILSON_Z * WILSON_Z;
    let centre = p + z2 / (2.0 * n);
    let margin = WILSON_Z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((centre - margin) / (1.0 + z2 / n)).max(0.0)
}

fn material_change(old: i32, new: i32) -> bool {
    // Costs are whole milliseconds, so a floor above 1 leaves a stale value: with
    // the former 10 ms floor a link whose cost settled at 5 never reported its
    // true 1 and lost to a two-hop path costing 2.
    (old - new).abs() >= (old / 5).max(1)
}

impl LinkQuality {
    pub(crate) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) fn record(&mut self, now: Instant, rtt_us: Option<u64>) {
        self.sequence = self.sequence.wrapping_add(1);
        self.samples
            .retain(|(at, _)| now.duration_since(*at) <= WINDOW);
        if self.samples.is_empty() {
            self.smoothed_rtt_us = None;
        }
        if let Some(rtt) = rtt_us {
            self.smoothed_rtt_us = Some(match self.smoothed_rtt_us {
                Some(previous) => RTT_SMOOTHING * previous + (1.0 - RTT_SMOOTHING) * rtt as f64,
                None => rtt as f64,
            });
        }
        self.samples.push_back((now, rtt_us));
        while self.samples.len() > MAX_SAMPLES {
            self.samples.pop_front();
        }
        let dead = self.samples.len() >= DEAD_AFTER_FAILURES
            && self
                .samples
                .iter()
                .rev()
                .take(DEAD_AFTER_FAILURES)
                .all(|(_, rtt)| rtt.is_none());
        if dead {
            self.published = UNKNOWN_COST;
            self.candidate = None;
            return;
        }
        let successes = self.samples.iter().filter(|(_, rtt)| rtt.is_some()).count();
        if self.samples.len() < MIN_SAMPLES || successes == 0 {
            self.published = UNKNOWN_COST;
            self.candidate = None;
            return;
        }
        // Latency follows the smoothed RTT so a path that gets faster can win
        // again quickly; only the loss estimate needs the long window.
        let smoothed_us = self.smoothed_rtt_us.unwrap_or_default();
        let latency_ms = ((smoothed_us / 1000.0) as u64).max(1);
        let failures = self.samples.len() - successes;
        // The existing ping deadline is 2000 ms. Charge its expected retry cost,
        // rather than multiplying a sub-millisecond RTT by the success ratio.
        // Using the lower confidence bound of the loss rate keeps equal, low
        // random loss on every path from flapping the route.
        // Without a tolerance, the lower bound after one lost probe (0.3%) is still
        // 6 ms, which exceeds the whole cost of a sub-millisecond link.
        let loss = (loss_lower_bound(failures, self.samples.len()) - LOSS_TOLERANCE).max(0.0);
        let penalty = (2000.0 * loss / (1.0 - loss)) as u64;
        let cost = (latency_ms + penalty).min(UNKNOWN_COST as u64) as i32;
        if !material_change(self.published, cost) {
            self.candidate = None;
            return;
        }
        // Confirm the direction, not the value: a cost that is still falling
        // after a recovery never repeats itself, yet every estimate says "lower".
        let higher = cost > self.published;
        let confirmations = match self.candidate {
            Some((direction, count)) if direction == higher => count + 1,
            _ => 1,
        };
        self.candidate = Some((higher, confirmations));
        if confirmations >= 3 {
            self.published = cost;
            self.candidate = None;
        }
    }

    pub(crate) fn cost(&self, now: Instant) -> i32 {
        if self
            .samples
            .back()
            .is_none_or(|(at, _)| now.duration_since(*at) > FRESHNESS)
        {
            UNKNOWN_COST
        } else {
            self.published
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lossy_submillisecond_path_loses_to_clean_two_hop_path_and_recovers() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..20 {
            quality.record(
                start + Duration::from_secs(i),
                if i % 3 == 0 { None } else { Some(500) },
            );
        }
        assert!(quality.cost(start + Duration::from_secs(20)) > 2 * 50);
        for i in 20..130 {
            quality.record(start + Duration::from_secs(i), Some(500));
        }
        assert!(quality.cost(start + Duration::from_secs(130)) < 10);
        assert_eq!(quality.cost(start + Duration::from_secs(137)), UNKNOWN_COST);
    }
    #[test]
    fn isolated_losses_do_not_penalize_a_path() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..200 {
            quality.record(
                start + Duration::from_secs(i),
                if i % 60 == 30 { None } else { Some(50_000) },
            );
            if i >= 6 {
                let cost = quality.cost(start + Duration::from_secs(i));
                // A single lost probe used to add about 105 ms of cost.
                assert!((50..=70).contains(&cost), "at {i}: {cost}");
            }
        }
    }
    #[test]
    fn consecutive_failures_mark_the_link_dead_at_once() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..60 {
            quality.record(start + Duration::from_secs(i), Some(50_000));
        }
        assert_eq!(quality.cost(start + Duration::from_secs(60)), 50);
        for i in 60..64 {
            quality.record(start + Duration::from_secs(i), None);
        }
        // Four failures raise the loss penalty but do not make the link dead.
        assert!(quality.cost(start + Duration::from_secs(64)) < UNKNOWN_COST);
        quality.record(start + Duration::from_secs(64), None);
        assert_eq!(quality.cost(start + Duration::from_secs(65)), UNKNOWN_COST);
    }
    #[test]
    fn rtt_improvement_is_not_held_back_by_the_loss_window() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..60 {
            quality.record(start + Duration::from_secs(i), Some(160_000));
        }
        assert_eq!(quality.cost(start + Duration::from_secs(60)), 160);
        for i in 60..80 {
            quality.record(start + Duration::from_secs(i), Some(1_000));
        }
        // The relay alternative costs about 3 ms; the link must be able to win
        // well before the old samples leave the 60-sample loss window.
        assert!(quality.cost(start + Duration::from_secs(80)) < 10);
    }
    #[test]
    fn published_cost_settles_on_the_true_low_latency_after_recovery() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..60 {
            quality.record(start + Duration::from_secs(i), Some(160_000));
        }
        for i in 60..200 {
            quality.record(start + Duration::from_secs(i), Some(400));
        }
        // A cost left at 5 or 6 would lose to a two-hop path costing 2.
        assert_eq!(quality.cost(start + Duration::from_secs(200)), 1);
    }
    #[test]
    fn one_lost_probe_does_not_move_a_submillisecond_link() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..60 {
            quality.record(start + Duration::from_secs(i), Some(500));
        }
        quality.record(start + Duration::from_secs(60), None);
        let mut worst = 0;
        for i in 61..120 {
            quality.record(start + Duration::from_secs(i), Some(500));
            worst = worst.max(quality.cost(start + Duration::from_secs(i)));
        }
        // A two-hop path costs 2; one failure must not make this link lose to it.
        assert!(worst <= 1, "cost rose to {worst} after one lost probe");
    }

    #[test]
    fn sustained_loss_is_penalized() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..120 {
            quality.record(
                start + Duration::from_secs(i),
                if i % 10 == 0 { None } else { Some(50_000) },
            );
        }
        // Must lose to a clean two-hop path of two 50 ms legs.
        assert!(quality.cost(start + Duration::from_secs(120)) > 100);
    }
    #[test]
    fn requires_samples_and_confirmations_and_ignores_small_jitter() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..6 {
            quality.record(start + Duration::from_secs(i), Some(40_000));
        }
        assert_eq!(quality.cost(start + Duration::from_secs(6)), UNKNOWN_COST);
        quality.record(start + Duration::from_secs(6), Some(40_000));
        assert_eq!(quality.cost(start + Duration::from_secs(7)), 40);
        for i in 7..100 {
            quality.record(
                start + Duration::from_secs(i),
                Some(if i % 2 == 0 { 43_000 } else { 37_000 }),
            );
            assert_eq!(quality.cost(start + Duration::from_secs(i)), 40);
        }
    }
    #[test]
    fn old_samples_do_not_count_toward_warmup() {
        let start = Instant::now();
        let mut quality = LinkQuality::default();
        for i in 0..10 {
            quality.record(start + Duration::from_secs(i), Some(500));
        }
        quality.record(start + Duration::from_secs(200), Some(500));
        assert_eq!(quality.cost(start + Duration::from_secs(200)), UNKNOWN_COST);
    }
}
