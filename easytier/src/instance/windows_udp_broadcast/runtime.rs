use cidr::Ipv4Inet;
use easytier_core::gateway::udp_broadcast::PhysicalInterface;
use easytier_core::gateway::udp_broadcast::{
    BroadcastRelayConfig, NormalizedPacket, UdpBroadcastPacketRejection, UdpPacketSummary,
    normalize_udp_broadcast_packet,
};

use {
    crate::common::global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
    anyhow::Context,
    easytier_core::{
        gateway::udp_broadcast::UdpBroadcastRelayStats, host::packet::HostPacket,
        instance::CorePacketPlane,
    },
    network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig},
    std::{sync::Arc, time::Duration},
    tokio_util::task::AbortOnDropHandle,
    windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND},
            System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE},
        },
        core::HSTRING,
    },
};

use super::capture::BroadcastCapture;

const INTERFACE_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

fn log_ignored_udp_packet(packet: &[u8], rejection: UdpBroadcastPacketRejection) {
    let reason = rejection.reason();
    if let Some(summary) = UdpPacketSummary::parse(packet) {
        tracing::debug!(
            src = %summary.src,
            dst = %summary.dst,
            src_port = summary.src_port,
            dst_port = summary.dst_port,
            ip_len = summary.ip_len,
            udp_len = summary.udp_len,
            payload_len = summary.payload_len,
            reason,
            "ignored Windows UDP broadcast packet"
        );
    } else {
        tracing::debug!(
            packet_len = packet.len(),
            reason,
            "ignored malformed Windows UDP raw packet"
        );
    }
}

fn log_normalized_udp_packet(
    packet: &[u8],
    config: &BroadcastRelayConfig,
    normalized: &NormalizedPacket,
) {
    let Some(summary) = UdpPacketSummary::parse(packet) else {
        return;
    };

    tracing::debug!(
        src = %summary.src,
        dst = %summary.dst,
        src_port = summary.src_port,
        dst_port = summary.dst_port,
        ip_len = summary.ip_len,
        udp_len = summary.udp_len,
        payload_len = summary.payload_len,
        normalized_src = %config.virtual_ipv4().address(),
        normalized_dst = %normalized.destination,
        "normalized Windows UDP broadcast packet"
    );
}

fn log_captured_udp_packet(packet: &[u8]) {
    if let Some(summary) = UdpPacketSummary::parse(packet) {
        tracing::debug!(
            src = %summary.src,
            dst = %summary.dst,
            src_port = summary.src_port,
            dst_port = summary.dst_port,
            ip_len = summary.ip_len,
            udp_len = summary.udp_len,
            payload_len = summary.payload_len,
            "captured Windows UDP broadcast candidate"
        );
    } else {
        tracing::debug!(
            packet_len = packet.len(),
            "captured malformed Windows UDP broadcast candidate"
        );
    }
}

fn is_easytier_adapter(name: &str) -> anyhow::Result<bool> {
    // arch::windows::tun_name reserves the adapter name for its lifetime,
    // including custom names and adapters owned by another process.
    let identity = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, name.to_lowercase().as_bytes());
    let object_name = HSTRING::from(format!("Global\\EasyTier.TunName.{identity}"));
    // Only observe the reservation. Creating it could block a concurrent start.
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, &object_name) } {
        Ok(handle) => {
            unsafe { CloseHandle(handle)? };
            Ok(true)
        }
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn collect_physical_interfaces(virtual_ipv4: Ipv4Inet) -> anyhow::Result<Vec<PhysicalInterface>> {
    let mut ret = Vec::new();
    for iface in NetworkInterface::show().context("failed to list Windows network interfaces")? {
        if is_easytier_adapter(&iface.name)? {
            continue;
        }

        for addr in iface.addr {
            let Addr::V4(v4) = addr else {
                continue;
            };
            let physical = match PhysicalInterface::from_observation(
                v4.ip,
                v4.netmask,
                iface.internal,
                virtual_ipv4.address(),
            ) {
                Ok(Some(physical)) => physical,
                Ok(None) => continue,
                Err(non_contiguous) => {
                    tracing::debug!(
                        iface = %iface.name,
                        ip = %v4.ip,
                        mask = %non_contiguous.netmask(),
                        "ignoring interface with non-contiguous IPv4 netmask"
                    );
                    continue;
                }
            };
            ret.push(physical);
        }
    }
    Ok(ret)
}

fn issue_start_result_event(
    global_ctx: &ArcGlobalCtx,
    capture_backend: Option<&str>,
    error: Option<String>,
) {
    global_ctx.issue_event(GlobalCtxEvent::UdpBroadcastRelayStartResult {
        capture_backend: capture_backend.map(str::to_owned),
        error,
    });
}

async fn forward_normalized_packet(
    packet_plane: &CorePacketPlane,
    normalized: NormalizedPacket,
    stats: &UdpBroadcastRelayStats,
) {
    let ret = packet_plane
        .send_local_ip_packet(HostPacket::copy_from_payload(&normalized.packet))
        .await;

    let summary = UdpPacketSummary::parse(&normalized.packet);
    match ret {
        Ok(_) => {
            stats.record_forwarded();

            if let Some(summary) = summary {
                tracing::debug!(
                    src = %summary.src,
                    dst = %summary.dst,
                    src_port = summary.src_port,
                    dst_port = summary.dst_port,
                    ip_len = summary.ip_len,
                    udp_len = summary.udp_len,
                    payload_len = summary.payload_len,
                    peer_dst = %normalized.destination,
                    broadcast = true,
                    "forwarded Windows UDP broadcast packet"
                );
            } else {
                tracing::debug!(
                    packet_len = normalized.packet.len(),
                    peer_dst = %normalized.destination,
                    broadcast = true,
                    "forwarded Windows UDP broadcast packet"
                );
            }
        }
        Err(err) => {
            stats.record_forward_failed();

            if let Some(summary) = summary {
                tracing::debug!(
                    src = %summary.src,
                    dst = %summary.dst,
                    src_port = summary.src_port,
                    dst_port = summary.dst_port,
                    ip_len = summary.ip_len,
                    udp_len = summary.udp_len,
                    payload_len = summary.payload_len,
                    peer_dst = %normalized.destination,
                    broadcast = true,
                    ?err,
                    "failed to forward Windows UDP broadcast packet"
                );
            } else {
                tracing::debug!(
                    packet_len = normalized.packet.len(),
                    peer_dst = %normalized.destination,
                    broadcast = true,
                    ?err,
                    "failed to forward Windows UDP broadcast packet"
                );
            }
        }
    }
}

async fn relay_packet(
    packet_plane: &CorePacketPlane,
    packet: &[u8],
    config: &BroadcastRelayConfig,
    stats: &UdpBroadcastRelayStats,
) {
    stats.record_captured();
    if tracing::enabled!(tracing::Level::DEBUG) {
        log_captured_udp_packet(packet);
    }

    match normalize_udp_broadcast_packet(packet, config) {
        Ok(normalized) => {
            if tracing::enabled!(tracing::Level::DEBUG) {
                log_normalized_udp_packet(packet, config, &normalized);
            }
            forward_normalized_packet(packet_plane, normalized, stats).await;
        }
        Err(rejection) => {
            if tracing::enabled!(tracing::Level::DEBUG) {
                log_ignored_udp_packet(packet, rejection);
            }
            stats.record_ignored();
        }
    }
}

async fn refresh_interfaces(capture: &mut BroadcastCapture) {
    let virtual_ipv4 = *capture.config().virtual_ipv4();
    let interfaces =
        tokio::task::spawn_blocking(move || collect_physical_interfaces(virtual_ipv4)).await;

    match interfaces {
        Ok(Ok(interfaces)) => {
            capture.update(BroadcastRelayConfig::new(virtual_ipv4, interfaces));
        }
        Ok(Err(err)) => {
            tracing::debug!(?err, "failed to refresh UDP broadcast relay interfaces");
        }
        Err(err) => {
            tracing::debug!(?err, "UDP broadcast relay interface refresh task failed");
        }
    }
}

async fn relay_loop(
    packet_plane: Arc<CorePacketPlane>,
    mut capture: BroadcastCapture,
    stats: UdpBroadcastRelayStats,
) {
    let mut refresh = tokio::time::interval(INTERFACE_REFRESH_INTERVAL);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            packet = capture.recv() => {
                relay_packet(&packet_plane, &packet, &capture.config(), &stats).await;
            }
            _ = refresh.tick() => refresh_interfaces(&mut capture).await,
        }
    }
}

pub(crate) fn start(
    packet_plane: Arc<CorePacketPlane>,
    global_ctx: ArcGlobalCtx,
    virtual_ipv4: Ipv4Inet,
) -> anyhow::Result<AbortOnDropHandle<()>> {
    let physical_interfaces = match collect_physical_interfaces(virtual_ipv4) {
        Ok(interfaces) => interfaces,
        Err(err) => {
            issue_start_result_event(&global_ctx, None, Some(format!("{err:#}")));
            return Err(err);
        }
    };
    let config = BroadcastRelayConfig::new(virtual_ipv4, physical_interfaces);
    if config.physical_interfaces().is_empty() {
        let msg = "no physical IPv4 interface is available for UDP broadcast relay";
        issue_start_result_event(&global_ctx, None, Some(msg.to_owned()));
        anyhow::bail!(msg);
    }

    tracing::debug!(
        virtual_ipv4 = %config.virtual_ipv4(),
        physical_interfaces = ?config.physical_interfaces(),
        capture_backend = BroadcastCapture::BACKEND_NAME,
        "starting Windows UDP broadcast relay"
    );

    let capture = match BroadcastCapture::open(config).with_context(
        || "failed to capture Windows UDP broadcasts; administrator privileges are required",
    ) {
        Ok(capture) => capture,
        Err(err) => {
            issue_start_result_event(&global_ctx, None, Some(format!("{err:#}")));
            return Err(err);
        }
    };
    issue_start_result_event(&global_ctx, Some(BroadcastCapture::BACKEND_NAME), None);

    let stats = packet_plane.udp_broadcast_relay_stats();
    let task = tokio::spawn(relay_loop(packet_plane, capture, stats));
    Ok(AbortOnDropHandle::new(task))
}
