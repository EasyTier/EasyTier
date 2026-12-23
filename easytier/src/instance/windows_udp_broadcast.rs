use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[cfg(all(windows, feature = "tun"))]
mod capture;
#[cfg(all(windows, feature = "tun"))]
mod runtime;
#[cfg(all(windows, feature = "tun"))]
pub(crate) use runtime::start;

/// Recognizes the local loopback copy Windows makes of an outgoing broadcast
/// or multicast datagram.
///
/// Both carry the same interface index, so only the content tells that they
/// belong together. Their checksums can differ, because one of them may be
/// captured before checksum offload. The IPv4 identification usually
/// distinguishes retries, but a sender can reuse it. Each original therefore
/// matches only one copy.
#[derive(Default)]
struct LoopbackCopyFilter {
    recent: VecDeque<(Instant, Vec<u8>)>,
}

impl LoopbackCopyFilter {
    /// Expire unmatched originals when their copies never arrive.
    const WINDOW: Duration = Duration::from_secs(1);
    /// A copy directly follows its original, so a burst needs no more history.
    const MAX_RECENT: usize = 256;

    fn is_copy(&mut self, packet: &[u8], now: Instant) -> bool {
        let packet = Self::without_checksums(packet);

        while self
            .recent
            .front()
            .is_some_and(|(seen_at, _)| now.duration_since(*seen_at) >= Self::WINDOW)
        {
            self.recent.pop_front();
        }

        if let Some(index) = self.recent.iter().rposition(|(_, seen)| *seen == packet) {
            self.recent.remove(index);
            return true;
        }

        if self.recent.len() == Self::MAX_RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back((now, packet));
        false
    }

    fn without_checksums(packet: &[u8]) -> Vec<u8> {
        let mut packet = packet.to_vec();
        let udp_header = packet
            .first()
            .map_or(0, |version_ihl| usize::from(version_ihl & 0x0f) * 4);

        for checksum in [10..12, udp_header + 6..udp_header + 8] {
            if let Some(checksum) = packet.get_mut(checksum) {
                checksum.fill(0);
            }
        }
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(identification: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[4..6].copy_from_slice(&identification.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn loopback_copy_is_dropped_but_retries_are_kept() {
        let mut filter = LoopbackCopyFilter::default();
        let now = Instant::now();

        for identification in [1, 2, 2, 3] {
            let probe = packet(identification, b"probe");
            assert!(!filter.is_copy(&probe, now));
            assert!(filter.is_copy(&probe, now));
        }
    }

    #[test]
    fn copy_with_offloaded_checksums_is_dropped() {
        let mut filter = LoopbackCopyFilter::default();
        let now = Instant::now();
        let original = packet(1, b"probe");
        let mut copy = original.clone();
        copy[10..12].copy_from_slice(&[0x52, 0x06]);
        copy[26..28].copy_from_slice(&[0x6d, 0x5c]);

        assert!(!filter.is_copy(&original, now));
        assert!(filter.is_copy(&copy, now));
    }

    #[test]
    fn interleaved_copies_are_matched_to_their_original() {
        let mut filter = LoopbackCopyFilter::default();
        let now = Instant::now();
        let (first, second) = (packet(1, b"a"), packet(2, b"b"));

        assert!(!filter.is_copy(&first, now));
        assert!(!filter.is_copy(&second, now));
        assert!(filter.is_copy(&first, now));
        assert!(filter.is_copy(&second, now));
    }

    #[test]
    fn reused_identification_is_relayed_after_the_window() {
        let mut filter = LoopbackCopyFilter::default();
        let now = Instant::now();
        let probe = packet(1, b"probe");

        assert!(!filter.is_copy(&probe, now));
        assert!(!filter.is_copy(&probe, now + LoopbackCopyFilter::WINDOW));
    }

    #[test]
    fn history_is_bounded() {
        let mut filter = LoopbackCopyFilter::default();
        let now = Instant::now();

        for identification in 0..1000 {
            assert!(!filter.is_copy(&packet(identification, b"burst"), now));
        }
        assert_eq!(filter.recent.len(), LoopbackCopyFilter::MAX_RECENT);
    }
}
