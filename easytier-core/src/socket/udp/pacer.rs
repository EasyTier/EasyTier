//! Fixed-rate scheduling at the UDP socket, including repair datagrams.

use crate::foundation::time::{Duration, Instant, sleep_until};

pub(super) struct UdpPacer {
    rate_bps: u64,
    burst: Duration,
    finish: Instant,
    packets: u64,
    bytes: u64,
    waits: u64,
    waited: Duration,
    max_wait: Duration,
}

// Even the largest session datagram at 1 bit/s fits in u64 nanoseconds.
fn transmit_time(bytes: u64, rate_bps: u64) -> Duration {
    Duration::from_nanos((bytes * 8_000_000_000).div_ceil(rate_bps))
}

impl UdpPacer {
    pub(super) fn new(rate_bps: u64) -> Self {
        let burst_bytes = (rate_bps / 8_000).clamp(3_000, 65_536);
        Self {
            rate_bps,
            burst: transmit_time(burst_bytes, rate_bps),
            finish: Instant::now(),
            packets: 0,
            bytes: 0,
            waits: 0,
            waited: Duration::ZERO,
            max_wait: Duration::ZERO,
        }
    }

    /// Permit at most one burst of outstanding serialization time. An
    /// oversized packet can leave an empty bucket but owes its full cost.
    pub(super) async fn wait(&mut self, bytes: usize) -> Duration {
        let cost = transmit_time(bytes as u64, self.rate_bps);
        let now = Instant::now();
        let slack = self.burst.saturating_sub(cost);
        if self.finish > now + slack {
            sleep_until(self.finish - slack).await;
            let waited = now.elapsed();
            self.waits += 1;
            self.waited += waited;
            self.max_wait = self.max_wait.max(waited);
        }
        cost
    }

    pub(super) fn sent(&mut self, bytes: usize, cost: Duration) {
        // Late timer wakeups and socket stalls cannot bank extra credit.
        self.finish = self.finish.max(Instant::now()) + cost;
        self.packets += 1;
        self.bytes += bytes as u64;
    }
}

impl Drop for UdpPacer {
    fn drop(&mut self) {
        tracing::debug!(
            rate_bps = self.rate_bps,
            packets = self.packets,
            bytes = self.bytes,
            waits = self.waits,
            waited_us = self.waited.as_micros(),
            max_wait_us = self.max_wait.as_micros(),
            "UDP pacing session ended"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send(pacer: &mut UdpPacer, bytes: usize) {
        let cost = pacer.wait(bytes).await;
        pacer.sent(bytes, cost);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_and_late_wakeups_cannot_bank_more_than_one_burst() {
        let mut pacer = UdpPacer::new(80_000_000);
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(100)).await;
            let start = Instant::now();
            for bytes in [4000, 2000, 4000] {
                send(&mut pacer, bytes).await;
            }
            assert_eq!(start.elapsed(), Duration::ZERO);
            send(&mut pacer, 1000).await;
            assert!(start.elapsed() >= Duration::from_micros(100));
        }
        assert_eq!((pacer.packets, pacer.bytes, pacer.waits), (8, 22_000, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_datagram_is_charged_even_at_sub_byte_rates() {
        let mut pacer = UdpPacer::new(4);
        let start = Instant::now();
        send(&mut pacer, 4096).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        send(&mut pacer, 3000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(8192));
    }
}
