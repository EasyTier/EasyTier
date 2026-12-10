//! A smoltcp stack that answers for a set of IP addresses hijacked from the
//! peer packet pipeline.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;

use crate::instance::CorePacketPlane;
use crate::packet::{PacketType, ZCPacket};
use crate::peers::NicPacketFilter;
use crate::peers::peer_manager::PipelineRegistrationGuard;

use super::tokio_smoltcp::{
    self, BufferSize, Net, NetConfig, channel_device::ChannelDevice, smoltcp as smol,
};

type IngressSender = mpsc::Sender<io::Result<Vec<u8>>>;
type EgressReceiver = mpsc::Receiver<Vec<u8>>;

fn extract_dst_ip(payload: &[u8]) -> Option<IpAddr> {
    match payload.first()? >> 4 {
        4 => smol::wire::Ipv4Packet::new_checked(payload)
            .ok()
            .map(|pkt| IpAddr::V4(pkt.dst_addr())),
        6 => smol::wire::Ipv6Packet::new_checked(payload)
            .ok()
            .map(|pkt| IpAddr::V6(pkt.dst_addr())),
        _ => None,
    }
}

/// Diverts the packets addressed to `ips` into the hijack stack's ingress.
pub struct HijackPacketFilter {
    ips: HashSet<IpAddr>,
    ingress_tx: mpsc::Sender<io::Result<Vec<u8>>>,
}

impl HijackPacketFilter {
    pub fn new(ips: HashSet<IpAddr>, ingress_tx: mpsc::Sender<io::Result<Vec<u8>>>) -> Self {
        Self { ips, ingress_tx }
    }
}

#[async_trait::async_trait]
impl NicPacketFilter for HijackPacketFilter {
    async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket> {
        let dst = extract_dst_ip(data.payload())?;
        if !self.ips.contains(&dst) {
            return Some(data);
        }
        if let Err(error) = self.ingress_tx.try_send(Ok(data.payload().to_vec())) {
            tracing::trace!(?dst, ?error, "dropping hijacked packet: stack queue full");
        }
        None
    }
}

/// A smoltcp stack standing in for the IPs of `ips`: packets addressed to them
/// are diverted from the NIC pipeline into the stack, and the stack's replies
/// go back out through the local packet sender.
pub struct HijackStack {
    net: Net,
    _pipeline_guard: Option<PipelineRegistrationGuard>,
    _egress_task: Option<AbortOnDropHandle<()>>,
}

impl HijackStack {
    /// Builds the stack and the channel that bridges it to a device. The
    /// ingress sender feeds the stack; the egress receiver yields its packets.
    pub fn new_channel(ips: &HashSet<IpAddr>, mtu: usize) -> (Self, IngressSender, EgressReceiver) {
        let mut caps = smol::phy::DeviceCapabilities::default();
        caps.medium = smol::phy::Medium::Ip;
        caps.max_transmission_unit = mtu.max(1280);

        let (device, ingress_tx, egress_rx) = ChannelDevice::new(caps);

        // With any-IP on, the interface answers for every address; the seeds
        // only give each family a concrete address to configure the stack with.
        let v4_seed = ips
            .iter()
            .find_map(|ip| match *ip {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
                _ => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let v6_seed = ips
            .iter()
            .find_map(|ip| match *ip {
                IpAddr::V6(v6) if !v6.is_unspecified() => Some(v6),
                _ => None,
            })
            .unwrap_or(Ipv6Addr::UNSPECIFIED);

        let mut iface_config = smol::iface::Config::new(smol::wire::HardwareAddress::Ip);
        iface_config.random_seed = rand::random();

        let net = Net::new(
            device,
            NetConfig::new(
                iface_config,
                smol::wire::IpCidr::Ipv4(smol::wire::Ipv4Cidr::new(v4_seed, 0)),
                [IpAddr::V4(v4_seed), IpAddr::V6(v6_seed)]
                    .into_iter()
                    .filter(|seed| !seed.is_unspecified())
                    .map(|seed| match seed {
                        IpAddr::V4(v4) => smol::wire::IpAddress::Ipv4(v4),
                        IpAddr::V6(v6) => smol::wire::IpAddress::Ipv6(v6),
                    })
                    .collect(),
                Some(BufferSize {
                    tcp_rx_size: 1024 * 64,
                    tcp_tx_size: 1024 * 64,
                    udp_rx_size: 1024 * 64,
                    udp_tx_size: 1024 * 64,
                    udp_rx_meta_size: 64,
                    udp_tx_meta_size: 64,
                }),
            ),
        );
        if !v6_seed.is_unspecified() {
            net.add_ip_cidr(smol::wire::IpCidr::Ipv6(smol::wire::Ipv6Cidr::new(
                v6_seed, 0,
            )));
        }
        net.set_any_ip(true);

        (
            Self {
                net,
                _pipeline_guard: None,
                _egress_task: None,
            },
            ingress_tx,
            egress_rx,
        )
    }

    /// Diverts packets for `ips` from `packet_plane` into the stack and sends
    /// the stack's packets back through the same packet plane.
    pub async fn attach(packet_plane: &CorePacketPlane, ips: HashSet<IpAddr>, mtu: usize) -> Self {
        let (mut stack, ingress_tx, mut egress_rx) = Self::new_channel(&ips, mtu);

        let filter = HijackPacketFilter::new(ips, ingress_tx);
        let pipeline_guard = packet_plane
            .register_nic_packet_filter(Box::new(filter))
            .await;

        let local_sender = packet_plane.local_packet_sender();
        let my_peer_id = packet_plane.my_peer_id();
        let egress_task = tokio::spawn(async move {
            while let Some(raw) = egress_rx.recv().await {
                let mut pkt = ZCPacket::new_with_payload(&raw);
                pkt.fill_peer_manager_hdr(my_peer_id, my_peer_id, PacketType::Data as u8);
                if let Some(hdr) = pkt.mut_peer_manager_header() {
                    hdr.set_no_proxy(true);
                }
                if local_sender.send(pkt).await.is_err() {
                    break;
                }
            }
        });

        stack._pipeline_guard = Some(pipeline_guard);
        stack._egress_task = Some(AbortOnDropHandle::new(egress_task));
        stack
    }

    pub async fn udp_bind(&self, addr: SocketAddr) -> io::Result<tokio_smoltcp::UdpSocket> {
        self.net.udp_bind(addr).await
    }

    pub async fn tcp_bind(&self, addr: SocketAddr) -> io::Result<tokio_smoltcp::TcpListener> {
        self.net.tcp_bind(addr).await
    }
}
