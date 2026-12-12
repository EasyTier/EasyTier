use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use guarden::defer;
use quanta::Instant;
use rand::Rng;
use tokio::sync::RwLock;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::PeerId,
    connectivity::stun::StunInfoProvider,
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    socket::udp::{UdpBindOptions, VirtualUdpSocket},
};

use super::{
    SelectPunchListener, SelectPunchListenerResponse, SendPunchPacketBothEasySym,
    SendPunchPacketCone, SendPunchPacketEasySym, SendPunchPacketHardSym, UdpHolePunchRuntime,
    UdpHolePunchSignalError, UdpHolePunchSignaling, UdpNatType, UdpPunchSocket, UdpSocketArray,
    runtime::{MAX_EXTRA_LISTENER_MAPPED_ADDRS, is_valid_hole_punch_extra_addr},
};

#[derive(Debug, thiserror::Error)]
pub enum UdpHolePunchClientError {
    #[error("signaling: {0}")]
    Signaling(#[from] UdpHolePunchSignalError),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type UdpHolePunchClientResult<T> = Result<T, UdpHolePunchClientError>;

const UDP_ARRAY_SIZE_FOR_HARD_SYM: usize = 84;
const UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM: usize = 25;
const DST_PORT_OFFSET: u16 = 20;
const REMOTE_WAIT_TIME_MS: u64 = 5000;

fn collect_remote_listener_addrs(resp: &SelectPunchListenerResponse) -> Vec<SocketAddr> {
    let mut addrs = vec![resp.listener_mapped_addr];
    for addr in &resp.extra_listener_mapped_addrs {
        if is_valid_hole_punch_extra_addr(resp.listener_mapped_addr, *addr) && !addrs.contains(addr)
        {
            addrs.push(*addr);
            if addrs.len() > MAX_EXTRA_LISTENER_MAPPED_ADDRS {
                break;
            }
        }
    }
    addrs
}

pub fn apply_peer_easy_sym_port_offset(base_port: u16, peer_is_incremental: bool) -> u16 {
    if peer_is_incremental {
        base_port.saturating_add(DST_PORT_OFFSET)
    } else {
        base_port.saturating_sub(DST_PORT_OFFSET).max(1)
    }
}

#[tracing::instrument(skip(runtime, signaling), fields(dst_peer_id), err)]
pub async fn punch_cone_to_cone<R, S>(
    runtime: Arc<R>,
    signaling: Arc<S>,
    dst_peer_id: PeerId,
) -> UdpHolePunchClientResult<Option<UdpPunchSocket>>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchSignaling + 'static,
{
    tracing::info!(?dst_peer_id, "start hole punching");
    let tid = rand::random();

    let resp = signaling
        .select_punch_listener(
            dst_peer_id,
            SelectPunchListener {
                force_new: false,
                prefer_port_mapping: true,
                transaction_id: Some(tid),
            },
        )
        .await?;
    if resp
        .transaction_id
        .is_some_and(|registered| registered != tid)
    {
        return Err(UdpHolePunchSignalError::RemoteRejected(
            "listener registered a different hole-punch transaction".into(),
        )
        .into());
    }
    tracing::debug!(
        source_observation_registered = resp.transaction_id == Some(tid),
        "selected hole-punch listener"
    );
    let remote_mapped_addr = resp.listener_mapped_addr;
    let remote_addrs = collect_remote_listener_addrs(&resp);

    let local_socket = UdpHolePunchRuntime::bind_udp(
        runtime.as_ref(),
        UdpBindOptions::hole_punch_control().with_context(
            runtime
                .socket_context()
                .with_ip_version(crate::socket::IpVersion::V4),
        ),
    )
    .await?;
    let resolved = runtime
        .resolve_udp_public_addr(local_socket.clone())
        .await?;
    let local_mapped_addr = resolved.mapped_addr;
    let _local_port_mapping_lease = resolved.port_mapping_lease;

    tracing::debug!(
        ?local_mapped_addr,
        ?remote_addrs,
        "hole punch got remote listener"
    );

    let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();

    send_from_local_all(local_socket.as_ref(), &punch_packet, &remote_addrs)
        .await
        .map_err(anyhow::Error::from)?;

    let signaling_for_task = signaling.clone();
    let _punch_task = AbortOnDropHandle::new(tokio::spawn(async move {
        if let Err(e) = signaling_for_task
            .send_punch_packet_cone(
                dst_peer_id,
                SendPunchPacketCone {
                    listener_mapped_addr: remote_mapped_addr,
                    dest_addr: local_mapped_addr,
                    transaction_id: tid,
                    packet_count_per_batch: 1,
                    packet_batch_count: 10,
                    packet_interval_ms: 200,
                },
            )
            .await
        {
            tracing::error!(?e, "failed to call remote send punch packet");
        }
    }));

    // The session layer owns receive while connecting. A reachable listener can
    // reply to SYN's actual source even when the STUN candidate differs.
    for _ in 0..2 {
        let connect =
            runtime.connect_with_hole_punch_socket(local_socket.clone(), &remote_addrs, Some(tid));
        tokio::pin!(connect);
        loop {
            tokio::select! {
                result = &mut connect => {
                    match result {
                        Ok(socket) => {
                            tracing::info!(?socket, "hole punched");
                            return Ok(Some(socket));
                        }
                        Err(e) => {
                            tracing::error!(?e, "failed to connect with socket");
                            break;
                        }
                    }
                }
                _ = crate::foundation::time::sleep(std::time::Duration::from_millis(200)) => {
                    send_from_local_all(local_socket.as_ref(), &punch_packet, &remote_addrs)
                        .await
                        .map_err(anyhow::Error::from)?;
                }
            }
        }
    }

    Ok(None)
}

async fn send_from_local_all<S>(
    socket: &S,
    punch_packet: &[u8],
    remote_addrs: &[SocketAddr],
) -> io::Result<()>
where
    S: VirtualUdpSocket,
{
    let mut sent_any = false;
    let mut last_err = None;
    for &addr in remote_addrs {
        match socket.send_to(punch_packet, addr).await {
            Ok(_) => sent_any = true,
            Err(err) => {
                tracing::debug!(?err, ?addr, "cone hole punch send_to failed");
                last_err = Some(err);
            }
        }
    }
    if sent_any {
        Ok(())
    } else {
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty remote addrs")))
    }
}

pub struct UdpSymToConePunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchSignaling + 'static,
{
    runtime: Arc<R>,
    signaling: Arc<S>,
    stun: Arc<dyn StunInfoProvider>,
    udp_array: RwLock<Option<Arc<UdpSocketArray<R>>>>,
    try_direct_connect: AtomicBool,
    punch_predictably: AtomicBool,
}

#[derive(Clone)]
struct SymPunchRemote {
    listener_mapped_addr: SocketAddr,
    public_ips: Vec<Ipv4Addr>,
}

impl<R, S> UdpSymToConePunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchSignaling + 'static,
{
    pub fn new(runtime: Arc<R>, signaling: Arc<S>, stun: Arc<dyn StunInfoProvider>) -> Self {
        Self {
            runtime,
            signaling,
            stun,
            udp_array: RwLock::new(None),
            try_direct_connect: AtomicBool::new(true),
            punch_predictably: AtomicBool::new(true),
        }
    }

    pub fn set_try_direct_connect(&self, enabled: bool) {
        self.try_direct_connect.store(enabled, Ordering::Relaxed);
    }

    pub async fn clear_udp_array(&self) {
        let mut wlocked = self.udp_array.write().await;
        wlocked.take();
    }

    async fn prepare_udp_array(&self) -> anyhow::Result<Arc<UdpSocketArray<R>>> {
        let mut wlocked = self.udp_array.write().await;
        let udp_array = wlocked
            .get_or_insert_with(|| {
                Arc::new(UdpSocketArray::new_with_context(
                    UDP_ARRAY_SIZE_FOR_HARD_SYM,
                    self.runtime.clone(),
                    self.runtime.socket_context(),
                ))
            })
            .clone();
        // Successful candidates leave the array even if transport admission fails.
        // Refill only those slots so other candidates retain their NAT mappings.
        udp_array.start().await?;
        Ok(udp_array)
    }

    async fn get_base_port_for_easy_sym(&self, my_nat_info: UdpNatType) -> Option<u16> {
        if my_nat_info.is_easy_sym() {
            match self.stun.get_udp_port_mapping(0).await {
                Ok(addr) => Some(addr.port()),
                ret => {
                    tracing::warn!(?ret, "failed to get udp port mapping for easy sym");
                    None
                }
            }
        } else {
            None
        }
    }

    async fn remote_send_hole_punch_packet_predictable(
        signaling: Arc<S>,
        dst_peer_id: PeerId,
        remote: SymPunchRemote,
        base_port_for_easy_sym: Option<u16>,
        my_nat_info: UdpNatType,
        tid: u32,
        echo_observed_source: bool,
    ) -> bool {
        let Some(inc) = my_nat_info.get_inc_of_easy_sym() else {
            return false;
        };
        let req = SendPunchPacketEasySym {
            listener_mapped_addr: remote.listener_mapped_addr,
            public_ips: remote.public_ips,
            transaction_id: tid,
            base_port_num: base_port_for_easy_sym.unwrap() as u32,
            max_port_num: 50,
            is_incremental: inc,
            echo_observed_source,
        };
        tracing::debug!(?req, "send punch packet for easy sym start");
        let ret = signaling.send_punch_packet_easy_sym(dst_peer_id, req).await;
        tracing::debug!(?ret, "send punch packet for easy sym return");
        ret.is_ok()
    }

    async fn remote_send_hole_punch_packet_random(
        signaling: Arc<S>,
        dst_peer_id: PeerId,
        remote: SymPunchRemote,
        tid: u32,
        round: u32,
        port_index: u32,
        echo_observed_source: bool,
    ) -> Option<u32> {
        let req = SendPunchPacketHardSym {
            listener_mapped_addr: remote.listener_mapped_addr,
            public_ips: remote.public_ips,
            transaction_id: tid,
            round,
            port_index,
            echo_observed_source,
        };
        tracing::debug!(?req, "send punch packet for hard sym start");
        match signaling.send_punch_packet_hard_sym(dst_peer_id, req).await {
            Err(e) => {
                tracing::error!(?e, "failed to send punch packet for hard sym");
                None
            }
            Ok(resp) => Some(resp.next_port_index),
        }
    }

    async fn try_connect_punched_socket(
        &self,
        udp_array: &Arc<UdpSocketArray<R>>,
        tid: u32,
    ) -> anyhow::Result<Option<UdpPunchSocket>> {
        while let Some(socket) = udp_array.try_fetch_punched_socket(tid) {
            match self
                .runtime
                .connect_with_socket(socket.socket.clone(), socket.remote_addr)
                .await
            {
                Ok(socket) => return Ok(Some(socket)),
                Err(e) => {
                    tracing::error!(?e, "failed to connect with socket");
                    udp_array.add_new_socket(socket.socket).await?;
                }
            }
        }
        Ok(None)
    }

    async fn check_hole_punch_result<T>(
        &self,
        udp_array: &Arc<UdpSocketArray<R>>,
        packet: &[u8],
        tid: u32,
        remote_addrs: &[SocketAddr],
        punch_task: &AbortOnDropHandle<T>,
    ) -> anyhow::Result<Option<UdpPunchSocket>> {
        let mut finish_time: Option<Instant> = None;
        let mut step = 0usize;
        while finish_time.is_none() || finish_time.as_ref().unwrap().elapsed().as_millis() < 1000 {
            if step > 0 && step.is_multiple_of(12) {
                udp_array.send_once_with_all(packet, remote_addrs).await?;
            }
            step += 1;

            crate::foundation::time::sleep(std::time::Duration::from_millis(50)).await;

            if finish_time.is_none() && punch_task.is_finished() {
                finish_time = Some(Instant::now());
            }

            if let Some(socket) = self.try_connect_punched_socket(udp_array, tid).await? {
                return Ok(Some(socket));
            }
        }

        Ok(None)
    }

    async fn probe_post_spray(
        &self,
        packet: &[u8],
        tid: u32,
        remote_addrs: &[SocketAddr],
    ) -> anyhow::Result<Option<UdpPunchSocket>> {
        // Use fresh candidate sockets per probe round so failed/unreplied 5-tuples
        // (for example, an EasySym miss or upstream NAT blackhole) are not reused
        // with stale NAT mappings or poisoned peer conntrack state.
        for _ in 0..2 {
            let udp_array = Arc::new(UdpSocketArray::new_with_context(
                UDP_ARRAY_SIZE_FOR_HARD_SYM,
                self.runtime.clone(),
                self.runtime.socket_context(),
            ));
            udp_array.start().await?;
            udp_array.add_intreast_tid(tid);
            defer! { udp_array.remove_intreast_tid(tid); }

            udp_array.send_once_with_all(packet, remote_addrs).await?;
            for _ in 0..12 {
                crate::foundation::time::sleep(std::time::Duration::from_millis(50)).await;
                if let Some(socket) = self.try_connect_punched_socket(&udp_array, tid).await? {
                    return Ok(Some(socket));
                }
            }
        }

        Ok(None)
    }

    #[tracing::instrument(err(level = tracing::Level::ERROR), skip(self))]
    pub async fn do_hole_punching(
        &self,
        dst_peer_id: PeerId,
        round: u32,
        last_port_idx: &mut usize,
        my_nat_info: UdpNatType,
    ) -> UdpHolePunchClientResult<Option<UdpPunchSocket>> {
        let resp = self
            .signaling
            .select_punch_listener(
                dst_peer_id,
                SelectPunchListener {
                    force_new: false,
                    prefer_port_mapping: true,
                    transaction_id: None,
                },
            )
            .await?;

        let remote_mapped_addr = resp.listener_mapped_addr;
        let remote_addrs = collect_remote_listener_addrs(&resp);

        if round == 0 && self.try_direct_connect.load(Ordering::Relaxed) {
            let socket = self.runtime.bind_direct_connect_udp().await?;
            if let Ok(socket) = self
                .runtime
                .connect_with_hole_punch_socket(socket, &remote_addrs, None)
                .await
            {
                return Ok(Some(socket));
            }
        }

        let public_ips = self.stun.get_udp_public_ips();
        if public_ips.is_empty() {
            return Err(anyhow::anyhow!("failed to get public ips").into());
        }

        let port_index = *last_port_idx as u32;
        let base_port_for_easy_sym = self.get_base_port_for_easy_sym(my_nat_info).await;
        let sym_remote = SymPunchRemote {
            listener_mapped_addr: remote_mapped_addr,
            public_ips,
        };

        if resp.supports_sym_observed_echo {
            let mut easy_tid_used = None;
            if self.punch_predictably.load(Ordering::Relaxed) && base_port_for_easy_sym.is_some() {
                let easy_tid: u32 = rand::thread_rng().r#gen();
                easy_tid_used = Some(easy_tid);
                let easy_packet =
                    new_hole_punch_packet(easy_tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
                let rpc_ok = Self::remote_send_hole_punch_packet_predictable(
                    self.signaling.clone(),
                    dst_peer_id,
                    sym_remote.clone(),
                    base_port_for_easy_sym,
                    my_nat_info,
                    easy_tid,
                    true,
                )
                .await;
                if rpc_ok
                    && let Some(socket) = self
                        .probe_post_spray(&easy_packet, easy_tid, &remote_addrs)
                        .await?
                {
                    return Ok(Some(socket));
                }
            }

            let hard_tid: u32 = loop {
                let tid = rand::thread_rng().r#gen();
                if Some(tid) != easy_tid_used {
                    break tid;
                }
            };
            let hard_packet =
                new_hole_punch_packet(hard_tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
            let next_port_idx = Self::remote_send_hole_punch_packet_random(
                self.signaling.clone(),
                dst_peer_id,
                sym_remote,
                hard_tid,
                round,
                port_index,
                true,
            )
            .await;

            if let Some(next_idx) = next_port_idx {
                *last_port_idx = next_idx as usize;
                return Ok(self
                    .probe_post_spray(&hard_packet, hard_tid, &remote_addrs)
                    .await?);
            } else {
                *last_port_idx = rand::random();
                return Ok(None);
            }
        }

        let udp_array = self.prepare_udp_array().await?;

        let tid = rand::thread_rng().r#gen();
        let packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        udp_array.add_intreast_tid(tid);
        defer! { udp_array.remove_intreast_tid(tid); }

        udp_array.send_once_with_all(&packet, &remote_addrs).await?;

        if self.punch_predictably.load(Ordering::Relaxed) && base_port_for_easy_sym.is_some() {
            let signaling = self.signaling.clone();
            let punch_task = AbortOnDropHandle::new(tokio::spawn(
                Self::remote_send_hole_punch_packet_predictable(
                    signaling,
                    dst_peer_id,
                    sym_remote.clone(),
                    base_port_for_easy_sym,
                    my_nat_info,
                    tid,
                    false,
                ),
            ));
            let ret_socket = self
                .check_hole_punch_result(&udp_array, &packet, tid, &remote_addrs, &punch_task)
                .await?;

            let task_ret = punch_task.await;
            tracing::debug!(?ret_socket, ?task_ret, "predictable punch task got result");
            if let Some(socket) = ret_socket {
                return Ok(Some(socket));
            }
        }

        let signaling = self.signaling.clone();
        let punch_task =
            AbortOnDropHandle::new(tokio::spawn(Self::remote_send_hole_punch_packet_random(
                signaling,
                dst_peer_id,
                sym_remote,
                tid,
                round,
                port_index,
                false,
            )));
        let ret_socket = self
            .check_hole_punch_result(&udp_array, &packet, tid, &remote_addrs, &punch_task)
            .await?;

        let punch_task_result = punch_task.await;
        tracing::debug!(?punch_task_result, ?ret_socket, "punch task got result");

        if let Ok(Some(next_port_idx)) = punch_task_result {
            *last_port_idx = next_port_idx as usize;
        } else {
            *last_port_idx = rand::random();
        }

        Ok(ret_socket)
    }
}

pub struct UdpBothEasySymPunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchSignaling + 'static,
{
    runtime: Arc<R>,
    signaling: Arc<S>,
    stun: Arc<dyn StunInfoProvider>,
}

impl<R, S> UdpBothEasySymPunchClient<R, S>
where
    R: UdpHolePunchRuntime,
    S: UdpHolePunchSignaling + 'static,
{
    pub fn new(runtime: Arc<R>, signaling: Arc<S>, stun: Arc<dyn StunInfoProvider>) -> Self {
        Self {
            runtime,
            signaling,
            stun,
        }
    }

    #[tracing::instrument(ret, skip(self))]
    pub async fn do_hole_punching(
        &self,
        dst_peer_id: PeerId,
        my_nat_info: UdpNatType,
        peer_nat_info: UdpNatType,
        is_busy: &mut bool,
    ) -> UdpHolePunchClientResult<Option<UdpPunchSocket>> {
        *is_busy = false;

        let udp_array = UdpSocketArray::new_with_context(
            UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM,
            self.runtime.clone(),
            self.runtime.socket_context(),
        );
        udp_array.start().await?;

        let cur_mapped_addr = self.stun.get_udp_port_mapping(0).await?;
        let my_public_ip = match cur_mapped_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => {
                return Err(anyhow::anyhow!("ipv6 is not supported").into());
            }
        };
        let me_is_incremental = my_nat_info
            .get_inc_of_easy_sym()
            .ok_or(anyhow::anyhow!("me_is_incremental is required"))?;
        let peer_is_incremental = peer_nat_info
            .get_inc_of_easy_sym()
            .ok_or(anyhow::anyhow!("peer_is_incremental is required"))?;

        let tid = rand::random();
        udp_array.add_intreast_tid(tid);

        let remote_ret = self
            .signaling
            .send_punch_packet_both_easy_sym(
                dst_peer_id,
                SendPunchPacketBothEasySym {
                    transaction_id: tid,
                    public_ip: my_public_ip,
                    dst_port_num: apply_peer_easy_sym_port_offset(
                        cur_mapped_addr.port(),
                        me_is_incremental,
                    ) as u32,
                    udp_socket_count: UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM as u32,
                    wait_time_ms: REMOTE_WAIT_TIME_MS as u32,
                },
            )
            .await?;

        if remote_ret.is_busy {
            *is_busy = true;
            return Err(anyhow::anyhow!("remote is busy").into());
        }

        let mut remote_mapped_addr = remote_ret
            .base_mapped_addr
            .ok_or(anyhow::anyhow!("remote_mapped_addr is required"))?;

        let now = Instant::now();
        let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        remote_mapped_addr.set_port(apply_peer_easy_sym_port_offset(
            remote_mapped_addr.port(),
            peer_is_incremental,
        ));
        tracing::debug!(
            ?remote_mapped_addr,
            ?remote_ret,
            "start send hole punch packet for both easy sym"
        );

        while now.elapsed().as_millis() < (REMOTE_WAIT_TIME_MS + 1000).into() {
            udp_array
                .send_with_all(&punch_packet, remote_mapped_addr)
                .await?;

            crate::foundation::time::sleep(std::time::Duration::from_millis(100)).await;

            let Some(socket) = udp_array.try_fetch_punched_socket(tid) else {
                tracing::trace!(
                    ?remote_mapped_addr,
                    ?tid,
                    "no punched socket found, send some more hole punch packets"
                );
                continue;
            };

            tracing::info!(
                ?socket,
                ?remote_mapped_addr,
                ?tid,
                "got punched socket in both easy sym"
            );

            let connect_addr = socket.remote_addr;
            for _ in 0..2 {
                // The peer may still be receiving raw HolePunch packets. Keep
                // probing this candidate until it switches to a session listener.
                send_from_local_all(socket.socket.as_ref(), &punch_packet, &[connect_addr])
                    .await
                    .map_err(anyhow::Error::from)?;
                let connect = self
                    .runtime
                    .connect_with_socket(socket.socket.clone(), connect_addr);
                tokio::pin!(connect);
                loop {
                    tokio::select! {
                        result = &mut connect => {
                            match result {
                                Ok(socket) => return Ok(Some(socket)),
                                Err(e) => tracing::error!(?e, "failed to connect with socket"),
                            }
                            break;
                        }
                        _ = crate::foundation::time::sleep(std::time::Duration::from_millis(200)) => {
                            send_from_local_all(socket.socket.as_ref(), &punch_packet, &[connect_addr])
                                .await
                                .map_err(anyhow::Error::from)?;
                        }
                    }
                }
            }
            udp_array.add_new_socket(socket.socket).await?;
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use async_trait::async_trait;

    use super::*;
    use crate::{
        proto::common::{NatType, StunInfo},
        socket::udp::{UdpSessionSocket as _, VirtualUdpSocket},
    };

    struct MockSocket {
        local_addr: SocketAddr,
        incoming: std::sync::Mutex<std::collections::VecDeque<(Vec<u8>, SocketAddr)>>,
        incoming_notify: tokio::sync::Notify,
        sent: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        sent_notify: tokio::sync::Notify,
        drop_syn_packets: AtomicUsize,
        required_punch_packets: AtomicUsize,
        respond_only_to: Option<SocketAddr>,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            self.sent.lock().unwrap().push((data.to_vec(), addr));
            self.sent_notify.notify_waiters();
            if crate::packet::hole_punch_packet_tid(data, HOLE_PUNCH_PACKET_BODY_LEN).is_some()
                && self.required_punch_packets.load(Ordering::Relaxed) != 0
            {
                self.required_punch_packets.fetch_sub(1, Ordering::Relaxed);
                self.incoming
                    .lock()
                    .unwrap()
                    .push_back((data.to_vec(), addr));
                self.incoming_notify.notify_one();
            }
            if data.len() == 16 && data[4] == crate::packet::UdpPacketType::Syn as u8 {
                if self.respond_only_to.is_some_and(|allowed| allowed != addr) {
                    return Ok(data.len());
                }
                if self.required_punch_packets.load(Ordering::Relaxed) != 0 {
                    return Ok(data.len());
                }
                if self.drop_syn_packets.load(Ordering::Relaxed) != 0 {
                    self.drop_syn_packets.fetch_sub(1, Ordering::Relaxed);
                    return Ok(data.len());
                }
                let conn_id = u32::from_le_bytes(data[..4].try_into().unwrap());
                let magic = u64::from_le_bytes(data[8..].try_into().unwrap());
                self.incoming.lock().unwrap().push_back((
                    crate::socket::udp::new_sack_packet(conn_id, magic)
                        .into_bytes()
                        .to_vec(),
                    addr,
                ));
                self.incoming_notify.notify_one();
            }
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            loop {
                if let Some((data, addr)) = self.incoming.lock().unwrap().pop_front() {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    return Ok((len, addr));
                }
                self.incoming_notify.notified().await;
            }
        }
    }

    struct MockRuntime {
        bind_count: AtomicUsize,
        resolve_count: AtomicUsize,
        bind_options: tokio::sync::Mutex<Vec<UdpBindOptions>>,
        sockets: std::sync::Mutex<Vec<std::sync::Weak<MockSocket>>>,
        drop_syn_packets: usize,
        required_punch_packets: usize,
        respond_only_to: Option<SocketAddr>,
    }

    impl MockRuntime {
        fn new() -> Self {
            Self {
                bind_count: AtomicUsize::new(0),
                resolve_count: AtomicUsize::new(0),
                bind_options: tokio::sync::Mutex::new(Vec::new()),
                sockets: std::sync::Mutex::new(Vec::new()),
                drop_syn_packets: 0,
                required_punch_packets: 0,
                respond_only_to: None,
            }
        }
    }

    #[async_trait]
    impl UdpHolePunchRuntime for MockRuntime {
        type Socket = MockSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.bind_options.lock().await.push(options);
            let bind_idx = self.bind_count.fetch_add(1, Ordering::Relaxed);
            let socket = Arc::new(MockSocket {
                local_addr: SocketAddr::from(([127, 0, 0, 1], 10000 + bind_idx as u16)),
                incoming: std::sync::Mutex::new(std::collections::VecDeque::new()),
                incoming_notify: tokio::sync::Notify::new(),
                sent: std::sync::Mutex::new(Vec::new()),
                sent_notify: tokio::sync::Notify::new(),
                drop_syn_packets: AtomicUsize::new(self.drop_syn_packets),
                required_punch_packets: AtomicUsize::new(self.required_punch_packets),
                respond_only_to: self.respond_only_to,
            });
            self.sockets.lock().unwrap().push(Arc::downgrade(&socket));
            Ok(socket)
        }

        async fn resolve_udp_public_addr(
            &self,
            socket: Arc<Self::Socket>,
        ) -> anyhow::Result<super::super::UdpResolvedPublicAddr> {
            assert_eq!(socket.local_addr()?.port(), 10000);
            self.resolve_count.fetch_add(1, Ordering::Relaxed);
            Ok(super::super::UdpResolvedPublicAddr {
                mapped_addr: SocketAddr::from(([203, 0, 113, 1], 40000)),
                port_mapping_lease: None,
            })
        }

        async fn create_listener(
            &self,
            _prefer_port_mapping: bool,
        ) -> anyhow::Result<super::super::UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by cone client tests")
        }

        async fn create_port_bound_listener(
            &self,
            _port: u16,
        ) -> anyhow::Result<super::super::UdpPunchListener<Self::Socket>> {
            unimplemented!("not used by cone client tests")
        }

        async fn connect_with_socket(
            &self,
            socket: Arc<Self::Socket>,
            remote: SocketAddr,
        ) -> anyhow::Result<UdpPunchSocket> {
            let layer = Arc::new(crate::socket::udp::UdpSessionLayer::new(socket));
            let session = layer.connect(remote).await?;
            Ok(UdpPunchSocket::new(session, remote, layer))
        }

        async fn connect_with_hole_punch_socket(
            &self,
            socket: Arc<Self::Socket>,
            remotes: &[SocketAddr],
            hole_punch_tid: Option<u32>,
        ) -> anyhow::Result<UdpPunchSocket> {
            let layer = Arc::new(crate::socket::udp::UdpSessionLayer::new(socket));
            let session = layer
                .connect_for_hole_punch(remotes, hole_punch_tid)
                .await?;
            Ok(UdpPunchSocket::new(session, remotes[0], layer))
        }
    }

    #[derive(Default)]
    struct MockStunInfoProvider {
        port_mapping_count: AtomicUsize,
    }

    #[async_trait]
    impl StunInfoProvider for MockStunInfoProvider {
        fn get_stun_info(&self) -> StunInfo {
            StunInfo {
                public_ip: vec!["127.0.0.1".to_string()],
                ..Default::default()
            }
        }

        async fn get_udp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
            self.port_mapping_count.fetch_add(1, Ordering::Relaxed);
            Ok(SocketAddr::from(([203, 0, 113, 1], 10000)))
        }

        async fn get_tcp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
            unreachable!("TCP mapping is not used by UDP hole-punch tests")
        }

        fn update_stun_info(&self) {}
    }

    struct RejectingSignaling;

    #[async_trait]
    impl UdpHolePunchSignaling for RejectingSignaling {
        async fn select_punch_listener(
            &self,
            _dst_peer_id: PeerId,
            _request: SelectPunchListener,
        ) -> Result<super::super::SelectPunchListenerResponse, UdpHolePunchSignalError> {
            Err(UdpHolePunchSignalError::InvalidServiceKey)
        }

        async fn send_punch_packet_cone(
            &self,
            _dst_peer_id: PeerId,
            _request: SendPunchPacketCone,
        ) -> Result<(), UdpHolePunchSignalError> {
            Ok(())
        }

        async fn send_punch_packet_hard_sym(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketHardSym,
        ) -> Result<super::super::SendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
            unimplemented!("not used by cone client tests")
        }

        async fn send_punch_packet_easy_sym(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketEasySym,
        ) -> Result<(), UdpHolePunchSignalError> {
            unimplemented!("not used by cone client tests")
        }

        async fn send_punch_packet_both_easy_sym(
            &self,
            _dst_peer_id: PeerId,
            _request: super::super::SendPunchPacketBothEasySym,
        ) -> Result<super::super::SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError>
        {
            unimplemented!("not used by cone client tests")
        }
    }

    #[tokio::test]
    async fn cone_punch_does_not_bind_or_resolve_before_listener_rpc_succeeds() {
        let runtime = Arc::new(MockRuntime::new());
        let signaling = Arc::new(RejectingSignaling);

        let err = punch_cone_to_cone(runtime.clone(), signaling, 2)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            UdpHolePunchClientError::Signaling(UdpHolePunchSignalError::InvalidServiceKey)
        ));
        assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.resolve_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn default_direct_connect_bind_uses_direct_connect_purpose() {
        let runtime = MockRuntime::new();

        let socket = runtime.bind_direct_connect_udp().await.unwrap();

        assert_eq!(socket.local_addr().unwrap().port(), 10000);
        let bind_options = runtime.bind_options.lock().await;
        assert_eq!(
            bind_options.as_slice(),
            &[UdpBindOptions::direct_connect().with_ip_version(crate::socket::IpVersion::V4)]
        );
    }

    struct RecordingSignaling {
        listener_mapped_addr: SocketAddr,
        extra_listener_mapped_addrs: Vec<SocketAddr>,
        supports_sym_observed_echo: bool,
        fail_hard_sym: bool,
        listener_requests: tokio::sync::Mutex<Vec<SelectPunchListener>>,
        confirm_transaction_id: bool,
        easy_requests: tokio::sync::Mutex<Vec<SendPunchPacketEasySym>>,
        hard_requests: tokio::sync::Mutex<Vec<SendPunchPacketHardSym>>,
        both_requests: tokio::sync::Mutex<Vec<SendPunchPacketBothEasySym>>,
        both_response: super::super::SendPunchPacketBothEasySymResponse,
        next_port_index: u32,
    }

    #[tokio::test]
    async fn cone_connects_without_reverse_hole_punch_and_retries_dropped_syn() {
        for (drop_syn_packets, confirm_transaction_id) in
            [(0, true), (1, true), (0, false), (1, false)]
        {
            let mut runtime = MockRuntime::new();
            runtime.drop_syn_packets = drop_syn_packets;
            let runtime = Arc::new(runtime);
            let mut signaling = RecordingSignaling::new(0);
            signaling.confirm_transaction_id = confirm_transaction_id;
            let signaling = Arc::new(signaling);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                punch_cone_to_cone(runtime.clone(), signaling.clone(), 2),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 1);
            assert_eq!(runtime.resolve_count.load(Ordering::Relaxed), 1);
            let tid = signaling.listener_requests.lock().await[0]
                .transaction_id
                .unwrap();
            let socket = runtime.sockets.lock().unwrap()[0].upgrade().unwrap();
            let sent = socket.sent.lock().unwrap();
            let syns = sent
                .iter()
                .filter(|(packet, _)| packet[4] == crate::packet::UdpPacketType::Syn as u8)
                .count();
            assert_eq!(syns, drop_syn_packets + 1);
            assert!(sent.iter().any(|(packet, _)| {
                crate::packet::hole_punch_packet_tid(packet, HOLE_PUNCH_PACKET_BODY_LEN)
                    == Some(tid)
            }));
            assert!(
                sent.iter()
                    .all(|(_, addr)| *addr == SocketAddr::from(([127, 0, 0, 1], 30000)))
            );
            drop(sent);
            drop(result);
        }
    }

    #[tokio::test]
    async fn cancelling_cone_connect_releases_socket_and_receive_task() {
        let mut runtime = MockRuntime::new();
        runtime.drop_syn_packets = usize::MAX;
        let runtime = Arc::new(runtime);
        let task_runtime = runtime.clone();
        let task = tokio::spawn(async move {
            punch_cone_to_cone(task_runtime, Arc::new(RecordingSignaling::new(0)), 2).await
        });
        let socket = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let socket = runtime
                    .sockets
                    .lock()
                    .unwrap()
                    .first()
                    .and_then(std::sync::Weak::upgrade);
                if let Some(socket) = socket
                    && socket
                        .sent
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(packet, _)| packet[4] == crate::packet::UdpPacketType::Syn as u8)
                {
                    break socket;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let weak = Arc::downgrade(&socket);
        drop(socket);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    impl RecordingSignaling {
        fn new(next_port_index: u32) -> Self {
            Self {
                listener_mapped_addr: SocketAddr::from(([127, 0, 0, 1], 30000)),
                extra_listener_mapped_addrs: Vec::new(),
                supports_sym_observed_echo: true,
                fail_hard_sym: false,
                listener_requests: tokio::sync::Mutex::new(Vec::new()),
                confirm_transaction_id: true,
                easy_requests: tokio::sync::Mutex::new(Vec::new()),
                hard_requests: tokio::sync::Mutex::new(Vec::new()),
                both_requests: tokio::sync::Mutex::new(Vec::new()),
                both_response: super::super::SendPunchPacketBothEasySymResponse {
                    is_busy: false,
                    base_mapped_addr: Some(SocketAddr::from(([127, 0, 0, 1], 40144))),
                },
                next_port_index,
            }
        }

        fn with_listener_mapped_addr(mut self, addr: SocketAddr) -> Self {
            self.listener_mapped_addr = addr;
            self
        }

        fn with_extra_listener_mapped_addrs(mut self, addrs: Vec<SocketAddr>) -> Self {
            self.extra_listener_mapped_addrs = addrs;
            self
        }

        fn with_supports_sym_observed_echo(mut self, enabled: bool) -> Self {
            self.supports_sym_observed_echo = enabled;
            self
        }

        fn with_fail_hard_sym(mut self, fail: bool) -> Self {
            self.fail_hard_sym = fail;
            self
        }

        fn with_both_response(
            mut self,
            both_response: super::super::SendPunchPacketBothEasySymResponse,
        ) -> Self {
            self.both_response = both_response;
            self
        }
    }

    #[async_trait]
    impl UdpHolePunchSignaling for RecordingSignaling {
        async fn select_punch_listener(
            &self,
            _dst_peer_id: PeerId,
            request: SelectPunchListener,
        ) -> Result<super::super::SelectPunchListenerResponse, UdpHolePunchSignalError> {
            let transaction_id = self
                .confirm_transaction_id
                .then_some(request.transaction_id)
                .flatten();
            self.listener_requests.lock().await.push(request);
            Ok(super::super::SelectPunchListenerResponse {
                listener_mapped_addr: self.listener_mapped_addr,
                transaction_id,
                extra_listener_mapped_addrs: self.extra_listener_mapped_addrs.clone(),
                supports_sym_observed_echo: self.supports_sym_observed_echo,
            })
        }

        async fn send_punch_packet_cone(
            &self,
            _dst_peer_id: PeerId,
            _request: SendPunchPacketCone,
        ) -> Result<(), UdpHolePunchSignalError> {
            Ok(())
        }

        async fn send_punch_packet_hard_sym(
            &self,
            _dst_peer_id: PeerId,
            request: SendPunchPacketHardSym,
        ) -> Result<super::super::SendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
            self.hard_requests.lock().await.push(request);
            if self.fail_hard_sym {
                return Err(UdpHolePunchSignalError::Timeout);
            }
            Ok(super::super::SendPunchPacketHardSymResponse {
                next_port_index: self.next_port_index,
            })
        }

        async fn send_punch_packet_easy_sym(
            &self,
            _dst_peer_id: PeerId,
            request: SendPunchPacketEasySym,
        ) -> Result<(), UdpHolePunchSignalError> {
            self.easy_requests.lock().await.push(request);
            Ok(())
        }

        async fn send_punch_packet_both_easy_sym(
            &self,
            _dst_peer_id: PeerId,
            request: SendPunchPacketBothEasySym,
        ) -> Result<super::super::SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError>
        {
            self.both_requests.lock().await.push(request);
            Ok(self.both_response.clone())
        }
    }

    #[tokio::test]
    async fn sym_to_cone_easy_sym_uses_port_mapping_in_predictable_request() {
        let runtime = Arc::new(MockRuntime::new());
        let signaling = Arc::new(RecordingSignaling::new(42));
        let stun = Arc::new(MockStunInfoProvider::default());
        let client = UdpSymToConePunchClient::new(runtime.clone(), signaling.clone(), stun.clone());
        client.set_try_direct_connect(false);

        let mut last_port_idx = 7;
        let ret = client
            .do_hole_punching(2, 3, &mut last_port_idx, NatType::SymmetricEasyInc.into())
            .await
            .unwrap();

        assert!(ret.is_none());
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 1);

        let easy_requests = signaling.easy_requests.lock().await;
        assert_eq!(easy_requests.len(), 1);
        let req = &easy_requests[0];
        assert_eq!(
            req.listener_mapped_addr,
            SocketAddr::from(([127, 0, 0, 1], 30000))
        );
        assert_eq!(req.public_ips, vec![Ipv4Addr::new(127, 0, 0, 1)]);
        assert_eq!(req.base_port_num, 10000);
        assert_eq!(req.max_port_num, 50);
        assert!(req.is_incremental);

        let hard_requests = signaling.hard_requests.lock().await;
        assert_eq!(hard_requests.len(), 1);
        assert_eq!(last_port_idx, 42);
        drop(hard_requests);
        drop(easy_requests);

        client
            .do_hole_punching(2, 4, &mut last_port_idx, NatType::SymmetricEasyInc.into())
            .await
            .unwrap();
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 2);
        assert_eq!(
            runtime.bind_count.load(Ordering::Relaxed),
            8 * UDP_ARRAY_SIZE_FOR_HARD_SYM
        );
    }

    #[tokio::test]
    async fn sym_to_cone_hard_sym_sends_random_request_and_updates_port_index() {
        let runtime = Arc::new(MockRuntime::new());
        let signaling = Arc::new(RecordingSignaling::new(321));
        let stun = Arc::new(MockStunInfoProvider::default());
        let client = UdpSymToConePunchClient::new(runtime.clone(), signaling.clone(), stun.clone());
        client.set_try_direct_connect(false);

        let mut last_port_idx = 123;
        let ret = client
            .do_hole_punching(2, 4, &mut last_port_idx, NatType::Symmetric.into())
            .await
            .unwrap();

        assert!(ret.is_none());
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 0);
        assert!(signaling.easy_requests.lock().await.is_empty());

        let hard_requests = signaling.hard_requests.lock().await;
        assert_eq!(hard_requests.len(), 1);
        let req = &hard_requests[0];
        assert_eq!(
            req.listener_mapped_addr,
            SocketAddr::from(([127, 0, 0, 1], 30000))
        );
        assert_eq!(req.public_ips, vec![Ipv4Addr::new(127, 0, 0, 1)]);
        assert_eq!(req.round, 4);
        assert_eq!(req.port_index, 123);
        assert_eq!(last_port_idx, 321);
    }

    #[test]
    fn both_easy_sym_port_offset_stays_in_valid_port_range() {
        for (base, incremental, expected) in [
            (10000, true, 10020),
            (10000, false, 9980),
            (65516, true, 65535),
            (65530, true, 65535),
            (65535, true, 65535),
            (20, false, 1),
            (10, false, 1),
            (1, false, 1),
        ] {
            assert_eq!(apply_peer_easy_sym_port_offset(base, incremental), expected);
        }
    }

    #[tokio::test]
    async fn sym_to_cone_replenishes_candidates_after_connected_socket_is_dropped() {
        let runtime = Arc::new(MockRuntime::new());
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            Arc::new(RecordingSignaling::new(0)),
            Arc::new(MockStunInfoProvider::default()),
        );
        let array = client.prepare_udp_array().await.unwrap();
        let remote = SocketAddr::from(([203, 0, 113, 1], 30000));

        for tid in 0..=UDP_ARRAY_SIZE_FOR_HARD_SYM as u32 {
            array.add_interest_tid(tid);
            let socket = runtime
                .sockets
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .upgrade()
                .unwrap();
            socket.incoming.lock().unwrap().push_back((
                new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN)
                    .into_bytes()
                    .to_vec(),
                remote,
            ));
            socket.incoming_notify.notify_one();
            drop(socket);
            let punched = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                loop {
                    if let Some(socket) = array.try_fetch_punched_socket(tid) {
                        break socket;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            array.remove_interest_tid(tid);
            let connected = runtime
                .connect_with_socket(punched.socket, remote)
                .await
                .unwrap();
            // Model a successful UDP handshake followed by failed peer admission.
            drop(connected);

            assert!(Arc::ptr_eq(
                &array,
                &client.prepare_udp_array().await.unwrap()
            ));
            assert_eq!(
                runtime.bind_count.load(Ordering::Relaxed),
                UDP_ARRAY_SIZE_FOR_HARD_SYM + tid as usize + 1,
            );
        }
    }

    #[tokio::test]
    async fn both_easy_sym_keeps_probing_hit_until_remote_listener_is_ready() {
        let mut runtime = MockRuntime::new();
        // Initial probes produce a reverse hit, but the remote raw receiver
        // needs more probes before it can accept SYN as a session listener.
        runtime.required_punch_packets = 6;
        let runtime = Arc::new(runtime);
        let client = UdpBothEasySymPunchClient::new(
            runtime,
            Arc::new(RecordingSignaling::new(0)),
            Arc::new(MockStunInfoProvider::default()),
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.do_hole_punching(
                2,
                NatType::SymmetricEasyInc.into(),
                NatType::SymmetricEasyInc.into(),
                &mut false,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_some());
    }

    #[tokio::test]
    async fn both_easy_sym_sends_remote_request_and_reports_busy() {
        let runtime = Arc::new(MockRuntime::new());
        let stun = Arc::new(MockStunInfoProvider::default());
        let signaling = Arc::new(RecordingSignaling::new(0).with_both_response(
            super::super::SendPunchPacketBothEasySymResponse {
                is_busy: true,
                base_mapped_addr: None,
            },
        ));
        let client =
            UdpBothEasySymPunchClient::new(runtime.clone(), signaling.clone(), stun.clone());

        let mut is_busy = false;
        let err = client
            .do_hole_punching(
                2,
                NatType::SymmetricEasyInc.into(),
                NatType::SymmetricEasyDec.into(),
                &mut is_busy,
            )
            .await
            .unwrap_err();

        assert!(is_busy);
        assert!(err.to_string().contains("remote is busy"));
        assert_eq!(stun.port_mapping_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            runtime.bind_count.load(Ordering::Relaxed),
            UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM
        );

        let both_requests = signaling.both_requests.lock().await;
        assert_eq!(both_requests.len(), 1);
        let req = &both_requests[0];
        assert_eq!(req.public_ip, Ipv4Addr::new(203, 0, 113, 1));
        assert_eq!(req.dst_port_num, 10020);
        assert_eq!(
            req.udp_socket_count,
            UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM as u32
        );
        assert_eq!(req.wait_time_ms, REMOTE_WAIT_TIME_MS as u32);
    }

    fn inject_hole_punch(socket: &MockSocket, tid: u32, from: SocketAddr) {
        socket.incoming.lock().unwrap().push_back((
            new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN)
                .into_bytes()
                .to_vec(),
            from,
        ));
        socket.incoming_notify.notify_one();
    }

    async fn wait_first_socket_with_sent(
        runtime: &MockRuntime,
        min_sent: usize,
    ) -> Arc<MockSocket> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let maybe_socket = runtime
                    .sockets
                    .lock()
                    .unwrap()
                    .first()
                    .and_then(std::sync::Weak::upgrade);
                if let Some(socket) = maybe_socket {
                    if socket.sent.lock().unwrap().len() >= min_sent {
                        break socket;
                    }
                    socket.sent_notify.notified().await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn cone_punch_connects_to_observed_reverse_hole_punch_source() {
        let mapped_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let observed_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(observed_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(RecordingSignaling::new(0).with_listener_mapped_addr(mapped_addr));

        let punch_task = tokio::spawn({
            let runtime = runtime.clone();
            let signaling = signaling.clone();
            async move { punch_cone_to_cone(runtime, signaling, 2).await }
        });

        let socket = wait_first_socket_with_sent(&runtime, 1).await;
        let tid = signaling.listener_requests.lock().await[0]
            .transaction_id
            .unwrap();
        inject_hole_punch(&socket, tid, observed_addr);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            observed_addr
        );
    }

    #[tokio::test]
    async fn cone_punch_sends_to_extra_addrs_and_connects_over_extra_addr() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(0)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr]),
        );

        let punched = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            punch_cone_to_cone(runtime.clone(), signaling.clone(), 2),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            extra_addr
        );

        let tid = signaling.listener_requests.lock().await[0]
            .transaction_id
            .unwrap();
        let socket = runtime.sockets.lock().unwrap()[0].upgrade().unwrap();
        let sent = socket.sent.lock().unwrap();
        for expected in [primary_addr, extra_addr] {
            assert!(sent.iter().any(|(pkt, addr)| {
                *addr == expected
                    && crate::packet::hole_punch_packet_tid(pkt, HOLE_PUNCH_PACKET_BODY_LEN)
                        == Some(tid)
            }));
            assert!(sent.iter().any(|(pkt, addr)| {
                *addr == expected
                    && pkt.len() == 16
                    && pkt[4] == crate::packet::UdpPacketType::Syn as u8
            }));
        }
    }

    #[tokio::test]
    async fn sym_to_cone_connects_to_punched_socket_remote_addr() {
        let mapped_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let observed_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(observed_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(RecordingSignaling::new(0).with_listener_mapped_addr(mapped_addr));
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );
        client.set_try_direct_connect(false);

        let punch_task = tokio::spawn(async move {
            let mut last_port_idx = 0;
            client
                .do_hole_punching(2, 1, &mut last_port_idx, NatType::SymmetricEasyInc.into())
                .await
        });

        let socket = wait_first_socket_with_sent(&runtime, 1).await;
        let tid = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Some(req) = signaling.easy_requests.lock().await.first() {
                    break req.transaction_id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        inject_hole_punch(&socket, tid, observed_addr);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            observed_addr
        );
    }

    #[tokio::test]
    async fn both_easy_sym_connects_to_punched_socket_remote_addr() {
        let base_mapped_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let observed_addr = SocketAddr::from(([198, 51, 100, 20], 30042));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(observed_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(RecordingSignaling::new(0).with_both_response(
            super::super::SendPunchPacketBothEasySymResponse {
                is_busy: false,
                base_mapped_addr: Some(base_mapped_addr),
            },
        ));
        let client = UdpBothEasySymPunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );

        let punch_task = tokio::spawn(async move {
            let mut is_busy = false;
            client
                .do_hole_punching(
                    2,
                    NatType::SymmetricEasyInc.into(),
                    NatType::SymmetricEasyInc.into(),
                    &mut is_busy,
                )
                .await
        });

        let socket = wait_first_socket_with_sent(&runtime, 1).await;
        let tid = signaling.both_requests.lock().await[0].transaction_id;
        inject_hole_punch(&socket, tid, observed_addr);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            observed_addr
        );
        assert!(socket.sent.lock().unwrap().iter().any(|(packet, addr)| {
            *addr == observed_addr
                && crate::packet::hole_punch_packet_tid(packet, HOLE_PUNCH_PACKET_BODY_LEN)
                    == Some(tid)
        }));
    }

    #[tokio::test]
    async fn sym_to_cone_filters_caps_extra_addrs_connects_extra_and_reuses_pool() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addrs = vec![
            SocketAddr::from(([198, 51, 100, 21], 30000)),
            SocketAddr::from(([198, 51, 100, 22], 30000)),
            SocketAddr::from(([198, 51, 100, 23], 30000)),
            SocketAddr::from(([198, 51, 100, 24], 30000)),
        ];
        let capped_addr = SocketAddr::from(([198, 51, 100, 25], 30000));
        let raw_extra = vec![
            primary_addr,
            "[::1]:30000".parse().unwrap(),
            SocketAddr::from(([198, 51, 100, 99], 0)),
            SocketAddr::from(([0, 0, 0, 0], 30000)),
            SocketAddr::from(([224, 0, 0, 1], 30000)),
            SocketAddr::from(([255, 255, 255, 255], 30000)),
            extra_addrs[0],
            extra_addrs[0],
            extra_addrs[1],
            extra_addrs[2],
            extra_addrs[3],
            capped_addr,
        ];

        // Hit via an advertised extra WAN address without pre-filtered primary response.
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addrs[0]);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(11)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(raw_extra.clone()),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );
        client.set_try_direct_connect(false);

        let punch_task = tokio::spawn(async move {
            let mut last_port_idx = 0;
            client
                .do_hole_punching(2, 1, &mut last_port_idx, NatType::Symmetric.into())
                .await
        });

        let socket = wait_first_socket_with_sent(&runtime, 5).await;
        let tid = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Some(req) = signaling.hard_requests.lock().await.first() {
                    break req.transaction_id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        {
            let sent = socket.sent.lock().unwrap();
            assert!(sent.iter().any(|(_, addr)| *addr == primary_addr));
            for addr in &extra_addrs {
                assert!(sent.iter().any(|(_, sent_addr)| sent_addr == addr));
            }
            assert!(sent.iter().all(|(_, addr)| *addr != capped_addr));
            assert!(
                sent.iter()
                    .all(|(_, addr)| !addr.is_ipv6() && addr.port() != 0)
            );
        }
        inject_hole_punch(&socket, tid, extra_addrs[0]);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            extra_addrs[0]
        );

        // Legacy peer miss reuses the existing candidate socket pool rather than rebinding 84 new sockets.
        let miss_runtime = Arc::new(MockRuntime::new());
        let miss_signaling = Arc::new(
            RecordingSignaling::new(22)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(raw_extra)
                .with_supports_sym_observed_echo(false),
        );
        let miss_client = UdpSymToConePunchClient::new(
            miss_runtime.clone(),
            miss_signaling,
            Arc::new(MockStunInfoProvider::default()),
        );
        miss_client.set_try_direct_connect(false);
        let mut idx = 0;
        for _ in 0..2 {
            assert!(
                miss_client
                    .do_hole_punching(2, 1, &mut idx, NatType::Symmetric.into())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(idx, 22);
            assert_eq!(
                miss_runtime.bind_count.load(Ordering::Relaxed),
                UDP_ARRAY_SIZE_FOR_HARD_SYM
            );
        }
    }

    #[tokio::test]
    async fn sym_to_cone_try_direct_connect_uses_extra_addrs() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(0)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr]),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling,
            Arc::new(MockStunInfoProvider::default()),
        );

        let mut last_port_idx = 0;
        let punched = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.do_hole_punching(2, 0, &mut last_port_idx, NatType::Symmetric.into()),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            extra_addr
        );
        assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn sym_to_cone_skips_direct_connect_after_first_round() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(77)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr])
                .with_supports_sym_observed_echo(true),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );

        let mut last_port_idx = 0;
        let result = client
            .do_hole_punching(2, 1, &mut last_port_idx, NatType::Symmetric.into())
            .await
            .unwrap();
        assert!(result.is_none());
        assert_eq!(signaling.hard_requests.lock().await.len(), 1);
        assert_eq!(
            runtime.bind_count.load(Ordering::Relaxed),
            2 * UDP_ARRAY_SIZE_FOR_HARD_SYM
        );
    }

    #[tokio::test]
    async fn sym_to_cone_post_spray_uses_observed_echo_and_connects_on_winning_extra_addr() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(77)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr])
                .with_supports_sym_observed_echo(true),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );
        client.set_try_direct_connect(false);

        let punch_task = tokio::spawn(async move {
            let mut last_port_idx = 0;
            client
                .do_hole_punching(2, 1, &mut last_port_idx, NatType::SymmetricEasyInc.into())
                .await
        });

        let socket = wait_first_socket_with_sent(&runtime, 2).await;
        let easy_reqs = signaling.easy_requests.lock().await;
        assert_eq!(easy_reqs.len(), 1);
        assert!(easy_reqs[0].echo_observed_source);
        let tid = easy_reqs[0].transaction_id;
        drop(easy_reqs);

        inject_hole_punch(&socket, tid, extra_addr);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            extra_addr
        );
    }

    #[tokio::test]
    async fn sym_to_cone_post_spray_skips_probe_when_hard_sym_rpc_fails() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let runtime = Arc::new(MockRuntime::new());
        let signaling = Arc::new(
            RecordingSignaling::new(77)
                .with_listener_mapped_addr(primary_addr)
                .with_supports_sym_observed_echo(true)
                .with_fail_hard_sym(true),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );
        client.set_try_direct_connect(false);

        let mut last_port_idx = 5;
        let ret = client
            .do_hole_punching(2, 1, &mut last_port_idx, NatType::Symmetric.into())
            .await
            .unwrap();
        assert!(ret.is_none());
        assert_eq!(signaling.hard_requests.lock().await.len(), 1);
        assert!(signaling.hard_requests.lock().await[0].echo_observed_source);
        assert_eq!(runtime.bind_count.load(Ordering::Relaxed), 0);
        for weak in runtime.sockets.lock().unwrap().iter() {
            let sock = weak.upgrade().unwrap();
            assert!(sock.sent.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn sym_to_cone_post_spray_uses_fresh_sockets_after_easy_sym_miss() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(77)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr])
                .with_supports_sym_observed_echo(true),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );
        client.set_try_direct_connect(false);

        let punch_task = tokio::spawn(async move {
            let mut last_port_idx = 0;
            client
                .do_hole_punching(2, 1, &mut last_port_idx, NatType::SymmetricEasyInc.into())
                .await
        });

        // Wait for EasySym miss to transition into HardSym with a fresh socket pool.
        let hard_tid = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if let Some(req) = signaling.hard_requests.lock().await.first() {
                    break req.transaction_id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let socket = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let candidate = {
                    let sockets = runtime.sockets.lock().unwrap();
                    sockets
                        .get(2 * UDP_ARRAY_SIZE_FOR_HARD_SYM)
                        .and_then(std::sync::Weak::upgrade)
                };
                if let Some(socket) = candidate
                    && !socket.sent.lock().unwrap().is_empty()
                {
                    break socket;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        {
            let easy_reqs = signaling.easy_requests.lock().await;
            let hard_reqs = signaling.hard_requests.lock().await;
            assert_eq!(easy_reqs.len(), 1);
            assert_eq!(hard_reqs.len(), 1);
            assert!(easy_reqs[0].echo_observed_source);
            assert!(hard_reqs[0].echo_observed_source);
            assert_ne!(easy_reqs[0].transaction_id, hard_reqs[0].transaction_id);
        }
        assert_eq!(
            runtime.bind_count.load(Ordering::Relaxed),
            3 * UDP_ARRAY_SIZE_FOR_HARD_SYM
        );

        inject_hole_punch(&socket, hard_tid, extra_addr);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            extra_addr
        );
    }

    #[tokio::test]
    async fn sym_to_cone_legacy_peer_without_observed_echo_uses_pre_spray() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(extra_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(88)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr])
                .with_supports_sym_observed_echo(false),
        );
        let client = UdpSymToConePunchClient::new(
            runtime.clone(),
            signaling.clone(),
            Arc::new(MockStunInfoProvider::default()),
        );
        client.set_try_direct_connect(false);

        let punch_task = tokio::spawn(async move {
            let mut last_port_idx = 0;
            client
                .do_hole_punching(2, 1, &mut last_port_idx, NatType::SymmetricEasyInc.into())
                .await
        });

        let socket = wait_first_socket_with_sent(&runtime, 2).await;
        let tid = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Some(req) = signaling.easy_requests.lock().await.first() {
                    assert!(!req.echo_observed_source);
                    break req.transaction_id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        inject_hole_punch(&socket, tid, extra_addr);

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            extra_addr
        );
    }

    #[tokio::test]
    async fn cone_punch_sends_single_hole_punch_before_syn_without_burst() {
        let primary_addr = SocketAddr::from(([203, 0, 113, 10], 30000));
        let extra_addr = SocketAddr::from(([198, 51, 100, 20], 30000));
        let mut runtime = MockRuntime::new();
        runtime.respond_only_to = Some(primary_addr);
        let runtime = Arc::new(runtime);
        let signaling = Arc::new(
            RecordingSignaling::new(0)
                .with_listener_mapped_addr(primary_addr)
                .with_extra_listener_mapped_addrs(vec![extra_addr]),
        );

        let punch_task = tokio::spawn({
            let runtime = runtime.clone();
            let signaling = signaling.clone();
            async move { punch_cone_to_cone(runtime, signaling, 2).await }
        });

        let socket = wait_first_socket_with_sent(&runtime, 2).await;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        {
            let sent = socket.sent.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].1, primary_addr);
            assert_eq!(sent[1].1, extra_addr);
            assert!(sent.iter().all(|(pkt, _)| {
                crate::packet::hole_punch_packet_tid(pkt, HOLE_PUNCH_PACKET_BODY_LEN).is_some()
            }));
        }

        let punched = tokio::time::timeout(std::time::Duration::from_secs(2), punch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            punched.into_connected().0.session().peer_addr().unwrap(),
            primary_addr
        );
    }
}
