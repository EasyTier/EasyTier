use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::BytesMut;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;

use crate::packet::{ZCPacket, ZCPacketType};

use super::tokio_smoltcp::{BufferSize, Net, NetConfig, TcpListener, channel_device};
use crate::gateway::proxy::traits::TcpProxyStream;

pub struct SmolTcpStack {
    ingress_tx: mpsc::Sender<ZCPacket>,
    local_port: u16,
    output_rx: Mutex<Option<mpsc::Receiver<BytesMut>>>,
    listener: Mutex<TcpListener>,
    _net: Net,
    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

impl SmolTcpStack {
    pub async fn new(local_ip: Ipv4Addr, local_port: u16) -> anyhow::Result<Arc<Self>> {
        let tasks = Arc::new(std::sync::Mutex::new(JoinSet::new()));
        let mut cap = smoltcp::phy::DeviceCapabilities::default();
        cap.max_transmission_unit = 1280;
        cap.medium = smoltcp::phy::Medium::Ip;
        let (dev, stack_sink, stack_stream) = channel_device::ChannelDevice::new(cap);

        let (ingress_tx, mut ingress_rx) = mpsc::channel::<ZCPacket>(1000);
        tasks.lock().unwrap().spawn(async move {
            while let Some(packet) = ingress_rx.recv().await {
                tracing::trace!(
                    target: "easytier_core::gateway::stack",
                    ?packet,
                    "receive from peer send to smoltcp packet"
                );
                if let Err(err) = stack_sink.send(Ok(packet.payload_bytes())).await {
                    tracing::error!(
                        target: "easytier_core::gateway::stack",
                        ?err,
                        "send to smoltcp stack failed"
                    );
                }
            }
            tracing::error!(
                target: "easytier_core::gateway::stack",
                "smoltcp stack sink exited"
            );
        });

        let interface_config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        let net = Net::new(
            dev,
            NetConfig::new(
                interface_config,
                format!("{local_ip}/24").parse().unwrap(),
                vec![format!("{local_ip}").parse().unwrap()],
                Some(BufferSize {
                    tcp_rx_size: 1024 * 16,
                    tcp_tx_size: 1024 * 16,
                    ..Default::default()
                }),
            )
            .with_packet_tx_headroom(ZCPacketType::NIC.get_packet_offsets().payload_offset),
        );
        net.set_any_ip(true);
        let listener = net
            .tcp_bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local_port))
            .await
            .map_err(|error| anyhow::anyhow!("bind smoltcp listener failed: {error}"))?;

        Ok(Arc::new(Self {
            ingress_tx,
            local_port,
            output_rx: Mutex::new(Some(stack_stream)),
            listener: Mutex::new(listener),
            _net: net,
            tasks,
        }))
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub async fn send_ingress(&self, packet: ZCPacket) -> anyhow::Result<()> {
        self.ingress_tx
            .send(packet)
            .await
            .map_err(|err| anyhow::anyhow!("send to smoltcp ingress failed: {:?}", err))
    }

    pub async fn take_output_rx(&self) -> anyhow::Result<mpsc::Receiver<BytesMut>> {
        self.output_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow::anyhow!("smoltcp output receiver already taken"))
    }

    pub async fn accept(&self) -> anyhow::Result<(SocketAddr, Box<dyn TcpProxyStream>)> {
        let (stream, src) = self
            .listener
            .lock()
            .await
            .accept()
            .await
            .map_err(|error| anyhow::anyhow!("smoltcp listener accept failed: {error}"))?;
        tracing::info!(
            target: "easytier_core::gateway::stack",
            ?src,
            "smol tcp listener accepted"
        );
        Ok((src, Box::new(stream)))
    }
}

impl Drop for SmolTcpStack {
    fn drop(&mut self) {
        self.tasks.lock().unwrap().abort_all();
    }
}

pub fn output_dst_ip(data: &[u8]) -> anyhow::Result<IpAddr> {
    let ipv4 = smoltcp::wire::Ipv4Packet::new_checked(data)
        .map_err(|err| anyhow::anyhow!("smoltcp output is not an IPv4 packet: {:?}", err))?;
    Ok(IpAddr::V4(ipv4.dst_addr()))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use bytes::BytesMut;
    use smoltcp::wire::{Ipv4Address, TcpControl, TcpSeqNumber};

    use super::{SmolTcpStack, output_dst_ip};
    use crate::{
        gateway::smoltcp::tokio_smoltcp::test_utils::{TcpPackets, parse_tcp_packet},
        packet::{ZCPacket, ZCPacketType},
    };

    const LOCAL_ADDR: Ipv4Address = Ipv4Address::new(192, 88, 99, 254);
    const LOCAL_PORT: u16 = 8900;
    const PACKETS: TcpPackets = TcpPackets::new(LOCAL_ADDR, LOCAL_PORT);

    async fn recv_nic_packet(receiver: &mut tokio::sync::mpsc::Receiver<BytesMut>) -> ZCPacket {
        let data = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        ZCPacket::new_from_buf(data, ZCPacketType::NIC)
    }

    #[tokio::test]
    async fn accepts_concurrent_connections_with_one_logical_listener() {
        let stack = SmolTcpStack::new(LOCAL_ADDR, LOCAL_PORT).await.unwrap();
        let mut output = stack.take_output_rx().await.unwrap();
        let client_addr = Ipv4Address::new(192, 88, 99, 1);

        for (port, sequence) in [(40000, 1000), (40001, 2000)] {
            stack
                .send_ingress(ZCPacket::new_with_payload(&PACKETS.syn(
                    client_addr,
                    port,
                    sequence,
                )))
                .await
                .unwrap();
        }

        let mut syn_acks = Vec::new();
        for _ in 0..2 {
            let syn_ack = parse_tcp_packet(recv_nic_packet(&mut output).await.payload());
            assert_eq!(syn_ack.control, TcpControl::Syn);
            syn_acks.push((syn_ack.dst_port, syn_ack.sequence));
        }
        for (port, sequence) in syn_acks {
            let client_sequence = if port == 40000 { 1001 } else { 2001 };
            stack
                .send_ingress(ZCPacket::new_with_payload(&PACKETS.ack(
                    client_addr,
                    port,
                    TcpSeqNumber(client_sequence),
                    sequence + 1,
                )))
                .await
                .unwrap();
        }

        let mut peers = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..2 {
            let (peer, stream) = tokio::time::timeout(Duration::from_secs(1), stack.accept())
                .await
                .unwrap()
                .unwrap();
            peers.push(peer.port());
            streams.push(stream);
        }
        peers.sort_unstable();
        assert_eq!(peers, vec![40000, 40001]);
    }

    #[tokio::test]
    async fn output_preserves_payload_and_reuses_nic_headroom_buffer() {
        let stack = SmolTcpStack::new(LOCAL_ADDR, LOCAL_PORT).await.unwrap();
        let mut output = stack.take_output_rx().await.unwrap();
        let client_addr = Ipv4Address::new(192, 88, 99, 1);
        stack
            .send_ingress(ZCPacket::new_with_payload(&PACKETS.syn(
                client_addr,
                40000,
                1000,
            )))
            .await
            .unwrap();

        let raw = tokio::time::timeout(Duration::from_secs(1), output.recv())
            .await
            .unwrap()
            .unwrap();
        let headroom = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        assert!(raw.len() > headroom);
        assert!(raw[..headroom].iter().all(|byte| *byte == 0));

        let raw_ptr = raw.as_ptr();
        let packet = ZCPacket::new_from_buf(raw, ZCPacketType::NIC);
        assert_eq!(packet.payload().as_ptr(), raw_ptr.wrapping_add(headroom));
        assert_eq!(
            output_dst_ip(packet.payload()).unwrap(),
            IpAddr::V4(client_addr)
        );

        let summary = parse_tcp_packet(packet.payload());
        assert_eq!(summary.control, TcpControl::Syn);
        assert_eq!(summary.dst_port, 40000);
    }

    #[tokio::test]
    async fn ingress_payload_reaches_accepted_stream() {
        let stack = SmolTcpStack::new(LOCAL_ADDR, LOCAL_PORT).await.unwrap();
        let mut output = stack.take_output_rx().await.unwrap();
        let client_addr = Ipv4Address::new(192, 88, 99, 1);
        let client_port = 40000;
        let client_seq = 1000;

        stack
            .send_ingress(ZCPacket::new_with_payload(&PACKETS.syn(
                client_addr,
                client_port,
                client_seq,
            )))
            .await
            .unwrap();
        let syn_ack = parse_tcp_packet(recv_nic_packet(&mut output).await.payload());
        assert_eq!(syn_ack.control, TcpControl::Syn);

        stack
            .send_ingress(ZCPacket::new_with_payload(&PACKETS.ack(
                client_addr,
                client_port,
                TcpSeqNumber(client_seq + 1),
                syn_ack.sequence + 1,
            )))
            .await
            .unwrap();
        let (peer, mut stream) = tokio::time::timeout(Duration::from_secs(1), stack.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.port(), client_port);

        let payload = b"ingress payload";
        stack
            .send_ingress(ZCPacket::new_with_payload(&PACKETS.data(
                client_addr,
                client_port,
                client_seq + 1,
                syn_ack.sequence.0 + 1,
                payload,
            )))
            .await
            .unwrap();
        let mut received = vec![0; payload.len()];
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received.as_slice(), payload.as_slice());
    }
}
