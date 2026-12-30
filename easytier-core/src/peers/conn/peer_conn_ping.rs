use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use rand::{Rng, thread_rng};
use tokio::{
    sync::{broadcast, mpsc::error::TrySendError},
    task::JoinSet,
};

use crate::{
    config::PeerId,
    foundation::time::{Instant, Interval, interval, timeout},
    packet::{PacketType, ZCPacket},
    peers::{conn::peer_conn_liveness::PeerConnLiveness, context::ArcPeerContext, error::Error},
    tunnel::{
        mpsc::MpscTunnelSender,
        stats::{Throughput, WindowLatency},
    },
};

#[derive(Debug)]
enum PingResponse {
    Pong(u128),
    LivenessEcho,
}

const QUEUE_RTT_WINDOW: Duration = Duration::from_secs(5 * 60);
const QUEUE_RTT_MULTIPLIER: u32 = 2;
const MIN_QUEUE_DELAY_US: u32 = 50_000;

#[derive(Default)]
struct QueueDelayEstimate {
    samples: VecDeque<(Instant, u32)>,
    baseline_us: Option<u32>,
}

impl QueueDelayEstimate {
    fn record(&mut self, now: Instant, rtt_us: u32) -> u32 {
        while self
            .samples
            .front()
            .is_some_and(|(time, _)| now.duration_since(*time) >= QUEUE_RTT_WINDOW)
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rtt_us));

        let minimum_us = self
            .samples
            .iter()
            .map(|(_, sample)| *sample)
            .min()
            .unwrap();
        let baseline_us = match self.baseline_us {
            Some(previous) if minimum_us > previous => {
                previous + (minimum_us - previous).div_ceil(8)
            }
            _ => minimum_us,
        };
        self.baseline_us = Some(baseline_us);
        baseline_us
            .saturating_mul(QUEUE_RTT_MULTIPLIER)
            .max(MIN_QUEUE_DELAY_US)
    }
}

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    interval: Interval,
    max_interval: Duration,

    logic_time: u64,
    last_send_logic_time: u64,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("logic_time", &self.logic_time)
            .field("last_send_logic_time", &self.last_send_logic_time)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("max_interval", &self.max_interval)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(
        throughput: Arc<Throughput>,
        loss_counter: Arc<AtomicU32>,
        max_interval: Duration,
    ) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            interval: interval(Duration::from_secs(1)),
            max_interval,
            logic_time: 0,
            last_send_logic_time: 0,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    async fn tick(&mut self) {
        self.interval.tick().await;
        self.logic_time += 1;
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn should_send_ping(&mut self) -> bool {
        if self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // if tx increase but rx not increase, we should do pingpong more frequently
            self.backoff_idx = 0;
        }

        self.last_throughput = (*self.throughput).clone();

        let send_interval = Duration::from_secs(1 << self.backoff_idx).min(self.max_interval);
        if Duration::from_secs(self.logic_time - self.last_send_logic_time) < send_interval {
            return false;
        }

        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // use this makes two peers not pingpong at the same time
        if self.backoff_idx > self.max_backoff_idx - 2 && thread_rng().gen_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_logic_time = self.logic_time;
        true
    }
}

pub struct PeerConnPinger {
    pub(super) quality: Option<Arc<parking_lot::Mutex<super::link_quality::LinkQuality>>>,
    pub(super) fast_ping: Arc<AtomicBool>,
    my_peer_id: PeerId,
    peer_id: PeerId,
    sink: MpscTunnelSender,
    ctrl_sender: broadcast::Sender<ZCPacket>,
    latency_stats: Arc<WindowLatency>,
    loss_rate_stats: Arc<AtomicU32>,
    throughput_stats: Arc<Throughput>,
    context: ArcPeerContext,
    network_name: String,
    liveness: PeerConnLiveness,
    max_interval: Duration,
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl PeerConnPinger {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        my_peer_id: PeerId,
        peer_id: PeerId,
        sink: MpscTunnelSender,
        ctrl_sender: broadcast::Sender<ZCPacket>,
        latency_stats: Arc<WindowLatency>,
        loss_rate_stats: Arc<AtomicU32>,
        throughput_stats: Arc<Throughput>,
        context: ArcPeerContext,
        network_name: String,
        liveness: PeerConnLiveness,
        max_interval: Duration,
    ) -> Self {
        Self {
            quality: None,
            my_peer_id,
            fast_ping: Arc::new(AtomicBool::new(false)),
            peer_id,
            sink,
            latency_stats,
            ctrl_sender,
            loss_rate_stats,
            throughput_stats,
            context,
            network_name,
            liveness,
            max_interval,
        }
    }

    fn new_ping_packet(my_node_id: PeerId, peer_id: PeerId, seq: u32) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&seq.to_le_bytes());
        packet.fill_peer_manager_hdr(my_node_id, peer_id, PacketType::Ping as u8);
        packet
    }

    async fn do_pingpong_once(
        &self,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
        liveness_token: Option<u8>,
    ) -> Result<PingResponse, Error> {
        let now = Instant::now();
        // should add seq here. so latency can be calculated more accurately
        let req = Self::new_ping_packet(self.my_peer_id, self.peer_id, seq);
        let req_len = req.buf_len() as u64;
        self.sink.send(req).await?;
        self.context.record_control_tx(&self.network_name, req_len);

        let wait_for_pong = async {
            loop {
                match receiver.recv().await {
                    Ok(p) => {
                        let Some(seq_buf) = p.payload().first_chunk::<4>() else {
                            tracing::debug!("pingpong recv invalid packet, continue");
                            continue;
                        };
                        let resp_seq = u32::from_le_bytes(*seq_buf);
                        if resp_seq == seq {
                            break;
                        }
                    }
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
            Ok(())
        };
        tokio::pin!(wait_for_pong);
        let mut echo_received = false;
        let resp = timeout(Duration::from_secs(2), async {
            if let Some(token) = liveness_token {
                tokio::select! {
                    ret = &mut wait_for_pong => ret.map(|()| PingResponse::Pong(now.elapsed().as_micros())),
                    () = self.liveness.wait_for_echo(token) => {
                        if self.quality.is_some() {
                            // An echo must not turn a still-pending valid Pong into a quality failure.
                            echo_received = true;
                            wait_for_pong.await.map(|()| PingResponse::Pong(now.elapsed().as_micros()))
                        } else {
                            Ok(PingResponse::LivenessEcho)
                        }
                    },
                }
            } else {
                wait_for_pong
                    .await
                    .map(|()| PingResponse::Pong(now.elapsed().as_micros()))
            }
        })
        .await;

        tracing::trace!(?resp, echo_received, "wait ping response done");

        match resp {
            Ok(Ok(response)) => Ok(response),
            _ if echo_received => Ok(PingResponse::LivenessEcho),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(Error::WaitRespError(
                "wait ping response timeout".to_owned(),
            )),
        }
    }

    pub async fn pingpong(&mut self) {
        let my_node_id = self.my_peer_id;

        // one with 1% precision
        let loss_rate_stats_1 = WindowLatency::new(100);
        // disconnect the connection if lost 5 pingpong consecutively
        let loss_counter = Arc::new(AtomicU32::new(0));

        let (trigger_sender, mut trigger_receiver) = tokio::sync::mpsc::channel(1);
        let mut controller_tasks = JoinSet::new();
        let throughput = self.throughput_stats.clone();
        let controller_loss_counter = loss_counter.clone();
        let max_interval = self.max_interval;
        let fast_ping = self.fast_ping.clone();
        controller_tasks.spawn(async move {
            let mut controller =
                PingIntervalController::new(throughput, controller_loss_counter, max_interval);
            loop {
                controller.tick().await;
                controller.max_interval = if fast_ping.load(Ordering::Relaxed) {
                    Duration::from_secs(1)
                } else {
                    max_interval
                };
                if !controller.should_send_ping() {
                    continue;
                }
                match trigger_sender.try_send(()) {
                    Ok(()) | Err(TrySendError::Full(())) => {}
                    Err(TrySendError::Closed(())) => break,
                }
            }
        });

        let mut req_seq = 0u32;
        let mut queue_delay_estimate = QueueDelayEstimate::default();
        while trigger_receiver.recv().await.is_some() {
            tracing::debug!(
                "pingpong controller send pingpong task, seq: {}, node_id: {}",
                req_seq,
                my_node_id,
            );

            let liveness_token = (loss_counter.load(Ordering::Relaxed) > 0)
                .then(|| self.liveness.start_probe())
                .flatten();
            let mut receiver = self.ctrl_sender.subscribe();
            let ret = self
                .do_pingpong_once(&mut receiver, req_seq, liveness_token)
                .await;
            req_seq = req_seq.wrapping_add(1);

            if let Some(quality) = &self.quality {
                let rtt = match &ret {
                    Ok(PingResponse::Pong(lat)) => Some(*lat as u64),
                    _ => None,
                };
                quality.lock().record(std::time::Instant::now(), rtt);
            }
            if let Ok(response) = &ret {
                // A liveness echo proves reachability, not prompt delivery of a
                // queued packet. Only a matching Pong supplies an RTT sample.
                if let PingResponse::Pong(lat) = response {
                    let rtt_us = *lat as u32;
                    self.latency_stats.record_latency(rtt_us);
                    let max_delay_us = queue_delay_estimate.record(Instant::now(), rtt_us);
                    self.sink.set_max_queue_delay_us(max_delay_us);
                }
                if let Some(token) = liveness_token {
                    self.liveness.finish_probe(token);
                }
                loss_rate_stats_1.record_latency(0);
                loss_counter.store(0, Ordering::Relaxed);
            } else {
                loss_rate_stats_1.record_latency(1);
                loss_counter.fetch_add(1, Ordering::Relaxed);
            }

            let loss_rate_1: f64 = loss_rate_stats_1.get_latency_us();

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                "pingpong task recv pingpong_once result"
            );

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                my_node_id
            );

            if loss_counter.load(Ordering::Relaxed) >= 5 {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    "too many consecutive pingpong failures, closing the connection",
                );
                break;
            }

            self.loss_rate_stats
                .store((loss_rate_1 * 100.0) as u32, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        packet::PacketType,
        peers::conn::peer_conn_liveness::PeerConnLiveness,
        peers::test_support::NoopPeerContext,
        tunnel::{
            Tunnel, filter::TunnelWithFilter, mpsc::MpscTunnel, ring::create_ring_tunnel_pair,
        },
    };

    #[cfg(not(target_os = "wasi"))]
    async fn probe_with_early_echo(
        quality_mode: bool,
        pong_delay: Option<Duration>,
    ) -> (PingResponse, Duration) {
        let local_liveness = PeerConnLiveness::new();
        let remote_liveness = PeerConnLiveness::new();
        local_liveness.set_enabled(true);
        remote_liveness.set_enabled(true);
        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_transport = TunnelWithFilter::new(local_transport, local_liveness.clone());
        let mut local_tunnel = MpscTunnel::new(local_transport, None);
        let mut local_stream = local_tunnel.get_stream();
        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let reader_sender = ctrl_sender.clone();
        let local_reader = tokio::spawn(async move {
            while let Some(Ok(packet)) = local_stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Pong as u8 {
                    let _ = reader_sender.send(packet);
                }
            }
        });
        let remote_transport = TunnelWithFilter::new(remote_transport, remote_liveness);
        let (mut remote_stream, mut remote_sink) = remote_transport.split();
        let (pong_sent, pong_observed) = tokio::sync::oneshot::channel();
        let remote = tokio::spawn(async move {
            let mut request = remote_stream.next().await.unwrap().unwrap();
            let mut data = ZCPacket::new_with_payload(b"business traffic");
            data.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
            remote_sink.send(data).await.unwrap();
            if let Some(delay) = pong_delay {
                crate::foundation::time::sleep(delay).await;
                request.fill_peer_manager_hdr(2, 1, PacketType::Pong as u8);
                remote_sink.send(request).await.unwrap();
                let _ = pong_sent.send(());
            }
            futures::future::pending::<()>().await;
        });
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            local_tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            local_liveness.clone(),
            Duration::from_secs(1),
        );
        if quality_mode {
            pinger.quality = Some(Arc::new(parking_lot::Mutex::new(
                super::super::link_quality::LinkQuality::default(),
            )));
        }
        let token = local_liveness.start_probe().unwrap();
        let started = tokio::time::Instant::now();
        let result = timeout(
            Duration::from_secs(3),
            pinger.do_pingpong_once(&mut receiver, 7, Some(token)),
        )
        .await
        .unwrap()
        .unwrap();
        let elapsed = started.elapsed();
        if pong_delay.is_some() {
            timeout(Duration::from_secs(4), pong_observed)
                .await
                .unwrap()
                .unwrap();
        }
        local_liveness.finish_probe(token);
        remote.abort();
        local_reader.abort();
        (result, elapsed)
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn quality_probe_uses_pong_that_follows_a_liveness_echo() {
        let (result, _) = probe_with_early_echo(true, Some(Duration::from_millis(10))).await;
        assert!(
            matches!(result, PingResponse::Pong(_)),
            "a valid Pong within the probe deadline was replaced by {result:?}"
        );
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn quality_probe_with_only_an_echo_keeps_the_original_deadline() {
        let (result, elapsed) = probe_with_early_echo(true, None).await;
        assert!(matches!(result, PingResponse::LivenessEcho));
        assert_eq!(elapsed, Duration::from_secs(2));
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn quality_probe_does_not_wait_for_a_pong_beyond_its_deadline() {
        let (result, elapsed) = probe_with_early_echo(true, Some(Duration::from_secs(3))).await;
        assert!(matches!(result, PingResponse::LivenessEcho));
        assert_eq!(elapsed, Duration::from_secs(2));
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn default_probe_still_accepts_the_early_echo_immediately() {
        let (result, elapsed) = probe_with_early_echo(false, Some(Duration::from_millis(10))).await;
        assert!(matches!(result, PingResponse::LivenessEcho));
        assert_eq!(elapsed, Duration::ZERO);
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn echoed_liveness_survives_a_lagged_pong_receiver() {
        use crate::tunnel::filter::TunnelFilter;

        let liveness = PeerConnLiveness::new();
        liveness.set_enabled(true);
        let (transport, _remote) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(transport, None);
        let (ctrl_sender, mut receiver) = broadcast::channel(1);
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender.clone(),
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            liveness.clone(),
            Duration::from_secs(1),
        );
        pinger.quality = Some(Arc::new(parking_lot::Mutex::new(
            super::super::link_quality::LinkQuality::default(),
        )));
        let token = liveness.start_probe().unwrap();
        let replies = tokio::spawn(async move {
            tokio::task::yield_now().await;
            let mut echo = ZCPacket::new_with_payload(b"business traffic");
            echo.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
            echo.mut_peer_manager_header()
                .unwrap()
                .set_liveness_echo(token);
            assert!(liveness.after_received(Ok(echo)).is_some());
            crate::foundation::time::sleep(Duration::from_millis(10)).await;
            for seq in [100, 101] {
                let mut pong = PeerConnPinger::new_ping_packet(2, 1, seq);
                pong.fill_peer_manager_hdr(2, 1, PacketType::Pong as u8);
                ctrl_sender.send(pong).unwrap();
            }
        });
        let started = tokio::time::Instant::now();
        let response = timeout(
            Duration::from_secs(3),
            pinger.do_pingpong_once(&mut receiver, 7, Some(token)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(response, PingResponse::LivenessEcho));
        assert_eq!(started.elapsed(), Duration::from_millis(10));
        replies.await.unwrap();
    }

    #[test]
    fn queue_delay_uses_recent_minimum_and_adapts_upward_gradually() {
        let start = Instant::now();
        let mut estimate = QueueDelayEstimate::default();
        assert_eq!(estimate.record(start, 90_000), 180_000);
        assert_eq!(
            estimate.record(start + Duration::from_secs(1), 400_000),
            180_000
        );
        assert_eq!(estimate.record(start + QUEUE_RTT_WINDOW, 400_000), 257_500);
        assert_eq!(
            estimate.record(start + QUEUE_RTT_WINDOW + Duration::from_secs(1), 10_000),
            MIN_QUEUE_DELAY_US
        );
    }
    #[tokio::test]
    async fn pong_latency_includes_waiting_for_send_queue_capacity() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (left, right) = create_ring_socket_pair(1);
        let tunnel = MpscTunnel::new(RingTunnel::new(left, None), None);
        let remote = RingTunnel::new(right, None);
        let (mut stream, _sink) = remote.split();
        let sender = tunnel.get_sink();
        // Fill both the underlying ring and the MPSC queue without draining.
        assert!(
            timeout(Duration::from_millis(10), async {
                loop {
                    let mut packet = ZCPacket::new_with_payload(b"queued business");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    sender.send(packet).await.unwrap();
                }
            })
            .await
            .is_err()
        );

        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let pinger = PeerConnPinger::new(
            1,
            2,
            sender,
            ctrl_sender.clone(),
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );
        let probe = pinger.do_pingpong_once(&mut receiver, 1, None);
        tokio::pin!(probe);
        assert!(
            timeout(Duration::from_millis(50), &mut probe)
                .await
                .is_err()
        );
        let reply = tokio::spawn(async move {
            while let Some(Ok(packet)) = stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    ctrl_sender.send(packet).unwrap();
                    return;
                }
            }
            panic!("queued Ping was not delivered");
        });
        let PingResponse::Pong(rtt) = timeout(Duration::from_secs(1), probe)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected a measured Pong");
        };
        assert!(rtt >= 50_000, "send queue wait was excluded: {rtt} us");
        reply.await.unwrap();
    }

    #[tokio::test]
    async fn pong_without_a_sequence_number_is_skipped() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (left, right) = create_ring_socket_pair(1);
        let tunnel = MpscTunnel::new(RingTunnel::new(left, None), None);
        let (mut stream, _sink) = RingTunnel::new(right, None).split();
        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender.clone(),
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );
        let reply = async {
            let ping = stream.next().await.unwrap().unwrap();
            for payload in [&[][..], &[1], &[1, 0, 0]] {
                ctrl_sender
                    .send(ZCPacket::new_with_payload(payload))
                    .unwrap();
            }
            // The matching reply still completes the same probe.
            ctrl_sender.send(ping).unwrap();
        };
        let (ret, ()) = tokio::join!(pinger.do_pingpong_once(&mut receiver, 1, None), reply);
        assert!(matches!(ret, Ok(PingResponse::Pong(_))));
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn one_second_limit_disables_ping_backoff() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(1),
        );

        let started_at = tokio::time::Instant::now();
        for second in 0..100 {
            controller.tick().await;
            assert_eq!(started_at.elapsed(), Duration::from_secs(second));
            assert!(controller.should_send_ping());
            assert!(!controller.should_send_ping());
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn ping_backoff_respects_non_power_of_two_limit() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(3),
        );

        for tick in 1..=100 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), tick == 1 || tick % 3 == 0);
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn default_limit_preserves_backoff_and_loss_retries() {
        let loss_counter = Arc::new(AtomicU32::new(0));
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            loss_counter.clone(),
            Duration::from_secs(32),
        );

        for second in 1..=14 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), matches!(second, 1 | 3 | 7));
        }

        loss_counter.store(1, Ordering::Relaxed);
        for _ in 0..3 {
            controller.tick().await;
            assert!(controller.should_send_ping());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingress_traffic_does_not_mask_failed_round_trips() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let throughput = Arc::new(Throughput::new());
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            throughput.clone(),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );

        let ingress = tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_millis(100)).await;
                throughput.record_rx_bytes(1);
            }
        });

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        ingress.abort();

        assert!(
            result.is_ok(),
            "unrelated ingress traffic kept a failed round-trip alive"
        );
    }

    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn echoed_business_traffic_keeps_connection_alive_when_pongs_are_lost() {
        let local_liveness = PeerConnLiveness::new();
        let remote_liveness = PeerConnLiveness::new();
        local_liveness.set_enabled(true);
        remote_liveness.set_enabled(true);

        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_transport = TunnelWithFilter::new(local_transport, local_liveness.clone());
        let mut local_tunnel = MpscTunnel::new(local_transport, None);
        let mut local_stream = local_tunnel.get_stream();
        let local_reader =
            tokio::spawn(async move { while local_stream.next().await.is_some() {} });

        let remote_transport = TunnelWithFilter::new(remote_transport, remote_liveness);
        let (mut remote_stream, mut remote_sink) = remote_transport.split();
        let remote = tokio::spawn(async move {
            while let Some(Ok(_packet)) = remote_stream.next().await {
                let mut reply = ZCPacket::new_with_payload(b"business traffic");
                reply.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
                remote_sink.send(reply).await.unwrap();
            }
        });

        let (ctrl_sender, _) = broadcast::channel(16);
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            local_tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            local_liveness,
            Duration::from_secs(32),
        );

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        remote.abort();
        local_reader.abort();

        assert!(
            result.is_err(),
            "matching business-packet echoes did not keep the connection alive"
        );
    }
}
