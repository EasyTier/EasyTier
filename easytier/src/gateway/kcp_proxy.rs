use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use kcp_sys::{
    endpoint::{KcpEndpoint, KcpPacketReceiver},
    ffi_safe::KcpConfig,
    packet_def::{KcpPacket, KcpPacketHeader},
    stream::KcpStream,
};
use prost::Message;
use tokio::{
    sync::Mutex,
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use easytier_core::{
    gateway::proxy::traits::TcpProxyStream,
    gateway::proxy::wrapped_transport::{
        WrappedTransportAcceptedStream, WrappedTransportConnect, WrappedTransportDatagram,
        WrappedTransportDatagramBuffer, WrappedTransportDestinationIngress, WrappedTransportEngine,
        WrappedTransportEngineStart, WrappedTransportKind, WrappedTransportRole,
    },
};

use super::hedge::HedgeExt;
use crate::proto::peer_rpc::KcpConnData;

fn create_kcp_endpoint() -> KcpEndpoint {
    let mut kcp_endpoint = KcpEndpoint::new();
    kcp_endpoint.set_kcp_config_factory(Box::new(|conv| {
        let mut cfg = KcpConfig::new_turbo(conv);
        cfg.interval = Some(5);
        cfg
    }));
    kcp_endpoint
}

#[tracing::instrument]
async fn handle_kcp_output(
    mut output_receiver: KcpPacketReceiver,
    role: WrappedTransportRole,
    datagrams: tokio::sync::mpsc::Sender<WrappedTransportDatagram>,
) {
    while let Some(packet) = output_receiver.recv().await {
        let peer_id = match role {
            WrappedTransportRole::Source => packet.header().dst_session_id(),
            WrappedTransportRole::Destination => packet.header().src_session_id(),
        };
        if datagrams
            .send(WrappedTransportDatagram {
                transport: WrappedTransportKind::Kcp,
                role,
                peer_id,
                buffer: WrappedTransportDatagramBuffer::copy_from_payload(&packet.inner().freeze()),
            })
            .await
            .is_err()
        {
            break;
        }
    }
}

/// Checks that a packet for our destination endpoint belongs to a session of its sender,
/// and adds the sender to the connection data of a new session. The endpoint compares the
/// data of repeated SYNs, so do it for each of them.
fn attach_source_peer(packet: &mut bytes::BytesMut, from_peer_id: u32) -> anyhow::Result<()> {
    const HEADER_LEN: usize = std::mem::size_of::<KcpPacketHeader>();
    anyhow::ensure!(packet.len() >= HEADER_LEN, "KCP packet is too short");
    let kcp_packet = KcpPacket::from(std::mem::take(packet));
    let header = kcp_packet.header();
    anyhow::ensure!(
        header.src_session_id() == from_peer_id,
        "KCP session of peer {} is used by peer {from_peer_id}",
        header.src_session_id()
    );
    let is_new_session = header.is_syn() && !header.is_ack();
    *packet = kcp_packet.inner();
    if is_new_session {
        // Encode the data again instead of appending the field. What we append could
        // become a part of an incomplete field at the end.
        let mut conn_data = KcpConnData::decode(&packet[HEADER_LEN..])?;
        conn_data.local_src_peer_id = from_peer_id;
        packet.truncate(HEADER_LEN);
        conn_data.encode(packet)?;
    }
    Ok(())
}

async fn connect_kcp_source(
    kcp_endpoint: Arc<KcpEndpoint>,
    my_peer_id: u32,
    dst_peer_id: u32,
    src: SocketAddr,
    dst: SocketAddr,
) -> anyhow::Result<KcpStream> {
    let conn_data = KcpConnData {
        src: Some(src.into()),
        dst: Some(dst.into()),
        ..Default::default()
    };

    (0..5)
        .map(|_| {
            let kcp_endpoint = kcp_endpoint.clone();
            async move {
                let conn_id = kcp_endpoint
                    .connect(
                        Duration::from_secs(10),
                        my_peer_id,
                        dst_peer_id,
                        Bytes::from(conn_data.encode_to_vec()),
                    )
                    .await?;

                KcpStream::new(&kcp_endpoint, conn_id).context("failed to create kcp stream")
            }
        })
        .hedge(Duration::from_millis(200))
        .await
        .context("failed to connect to peer")
}

pub struct KcpProxySrc {
    kcp_endpoint: Arc<KcpEndpoint>,
    tasks: JoinSet<()>,
}

impl KcpProxySrc {
    pub async fn new(datagrams: tokio::sync::mpsc::Sender<WrappedTransportDatagram>) -> Self {
        let mut kcp_endpoint = create_kcp_endpoint();
        kcp_endpoint.run().await;

        let output_receiver = kcp_endpoint.output_receiver().unwrap();
        let mut tasks = JoinSet::new();

        tasks.spawn(handle_kcp_output(
            output_receiver,
            WrappedTransportRole::Source,
            datagrams,
        ));

        let kcp_endpoint = Arc::new(kcp_endpoint);

        Self {
            kcp_endpoint,
            tasks,
        }
    }

    pub fn get_kcp_endpoint(&self) -> Arc<KcpEndpoint> {
        self.kcp_endpoint.clone()
    }

    async fn stop(&mut self) {
        self.tasks.shutdown().await;
    }
}

pub struct KcpProxyDst {
    kcp_endpoint: Arc<KcpEndpoint>,
    destination_ingress: WrappedTransportDestinationIngress,
    tasks: JoinSet<()>,
    accept_cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

impl KcpProxyDst {
    pub async fn new(
        destination_ingress: WrappedTransportDestinationIngress,
        datagrams: tokio::sync::mpsc::Sender<WrappedTransportDatagram>,
    ) -> Self {
        let mut kcp_endpoint = create_kcp_endpoint();
        kcp_endpoint.run().await;

        let mut tasks = JoinSet::new();
        let output_receiver = kcp_endpoint.output_receiver().unwrap();
        tasks.spawn(handle_kcp_output(
            output_receiver,
            WrappedTransportRole::Destination,
            datagrams,
        ));
        Self {
            kcp_endpoint: Arc::new(kcp_endpoint),
            destination_ingress,
            tasks,
            accept_cancel: CancellationToken::new(),
            accept_task: None,
        }
    }

    #[tracing::instrument(ret, skip(destination_ingress))]
    async fn handle_one_in_stream(
        kcp_stream: KcpStream,
        destination_ingress: WrappedTransportDestinationIngress,
    ) -> anyhow::Result<()> {
        let mut conn_data = kcp_stream.conn_data().clone();
        let parsed_conn_data = KcpConnData::decode(&mut conn_data)
            .with_context(|| format!("failed to decode kcp conn data: {:?}", conn_data))?;
        let dst_socket: SocketAddr = parsed_conn_data
            .dst
            .ok_or(anyhow::anyhow!(
                "failed to get dst socket from kcp conn data: {:?}",
                parsed_conn_data
            ))?
            .into();
        let src_socket: SocketAddr = parsed_conn_data.src.unwrap_or_default().into();

        destination_ingress
            .submit(WrappedTransportAcceptedStream {
                src_peer_id: parsed_conn_data.local_src_peer_id,
                src: src_socket,
                dst: dst_socket,
                initial_acl_packet_size: conn_data.len(),
                stream: Box::new(kcp_stream),
            })
            .await
    }

    async fn run_accept_task(&mut self) {
        let kcp_endpoint = self.kcp_endpoint.clone();
        let destination_ingress = self.destination_ingress.clone();
        let cancel = self.accept_cancel.clone();
        self.accept_task = Some(tokio::spawn(async move {
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        streams.shutdown().await;
                        break;
                    }
                    accepted = kcp_endpoint.accept() => {
                        let Ok(conn) = accepted else {
                            streams.shutdown().await;
                            break;
                        };
                        let Some(stream) = KcpStream::new(&kcp_endpoint, conn) else {
                            tracing::warn!("failed to create accepted kcp stream");
                            continue;
                        };

                        let destination_ingress = destination_ingress.clone();
                        streams.spawn(async move {
                            let _ = Self::handle_one_in_stream(stream, destination_ingress).await;
                        });
                    }
                    _ = streams.join_next(), if !streams.is_empty() => {}
                }
            }
        }));
    }

    pub async fn start(&mut self) {
        self.run_accept_task().await;
    }

    async fn stop(&mut self) {
        self.accept_cancel.cancel();
        if let Some(task) = self.accept_task.as_mut() {
            let _ = task.await;
        }
        self.accept_task.take();
        self.tasks.shutdown().await;
    }
}

#[derive(Default)]
struct KcpProxyServiceState {
    src: Option<KcpProxySrc>,
    dst: Option<KcpProxyDst>,
}

impl KcpProxyServiceState {
    async fn stop(&mut self) {
        if let Some(dst) = &mut self.dst {
            dst.stop().await;
        }
        if let Some(src) = &mut self.src {
            src.stop().await;
        }
    }
}

pub struct KcpProxyService {
    state: Mutex<Option<KcpProxyServiceState>>,
}

impl KcpProxyService {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl WrappedTransportEngine for KcpProxyService {
    async fn prepare(&self, options: WrappedTransportEngineStart) -> anyhow::Result<()> {
        let mut state = self.state.lock().await;
        if state.is_some() {
            return Ok(());
        }
        let directions = options.directions;

        let src = if directions.source {
            let src = KcpProxySrc::new(options.datagrams.clone()).await;
            Some(src)
        } else {
            None
        };
        let dst = if directions.destination {
            let destination_ingress = options
                .destination_ingress
                .ok_or_else(|| anyhow!("KCP destination ingress is required"))?;
            let dst = KcpProxyDst::new(destination_ingress, options.datagrams).await;
            Some(dst)
        } else {
            None
        };

        *state = Some(KcpProxyServiceState { src, dst });
        Ok(())
    }

    async fn activate(&self) -> anyhow::Result<()> {
        let mut state = self.state.lock().await;
        let state = state
            .as_mut()
            .ok_or_else(|| anyhow!("KCP engine is not prepared"))?;
        if let Some(dst) = state.dst.as_mut() {
            dst.start().await;
        }
        Ok(())
    }

    async fn inject_peer_datagram(
        &self,
        role: WrappedTransportRole,
        from_peer_id: u32,
        payload: Bytes,
    ) -> anyhow::Result<()> {
        let mut payload = bytes::BytesMut::from(payload);
        if matches!(role, WrappedTransportRole::Destination) {
            attach_source_peer(&mut payload, from_peer_id)?;
        }
        let endpoint = {
            let state = self.state.lock().await;
            match (state.as_ref(), role) {
                (Some(state), WrappedTransportRole::Source) => {
                    state.src.as_ref().map(KcpProxySrc::get_kcp_endpoint)
                }
                (Some(state), WrappedTransportRole::Destination) => {
                    state.dst.as_ref().map(|dst| dst.kcp_endpoint.clone())
                }
                (None, _) => None,
            }
        }
        .ok_or_else(|| anyhow!("KCP {role:?} endpoint is not active"))?;

        endpoint
            .input_sender_ref()
            .send(KcpPacket::from(payload))
            .await
            .map_err(|error| anyhow!("failed to inject KCP datagram: {error}"))
    }

    async fn connect_source(
        &self,
        request: WrappedTransportConnect,
    ) -> anyhow::Result<Box<dyn TcpProxyStream>> {
        let endpoint = {
            let state = self.state.lock().await;
            state
                .as_ref()
                .and_then(|state| state.src.as_ref())
                .map(KcpProxySrc::get_kcp_endpoint)
        }
        .ok_or_else(|| anyhow!("KCP source endpoint is not prepared"))?;
        let stream = connect_kcp_source(
            endpoint,
            request.my_peer_id,
            request.dst_peer_id,
            request.src,
            request.dst,
        )
        .await?;
        Ok(Box::new(stream))
    }

    async fn stop(&self) {
        let mut state = self.state.lock().await;
        if let Some(active) = state.as_mut() {
            active.stop().await;
        }
        state.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kcp_packet(src_session_id: u32, is_syn: bool, payload: &[u8]) -> bytes::BytesMut {
        let mut packet = KcpPacket::new_with_payload(payload);
        packet
            .mut_header()
            .set_src_session_id(src_session_id)
            .set_dst_session_id(1)
            .set_syn(is_syn);
        packet.inner()
    }

    #[test]
    fn sessions_belong_to_the_peer_that_sends_the_packets() {
        let conn_data = KcpConnData {
            src: Some("10.0.0.2:1000".parse::<SocketAddr>().unwrap().into()),
            dst: Some("10.0.0.1:80".parse::<SocketAddr>().unwrap().into()),
            local_src_peer_id: 3,
        };

        let mut packet = kcp_packet(2, true, &conn_data.encode_to_vec());
        attach_source_peer(&mut packet, 2).unwrap();
        let packet = KcpPacket::from(packet);
        assert!(packet.header().is_syn());
        let received = KcpConnData::decode(packet.payload()).unwrap();
        assert_eq!(received.local_src_peer_id, 2);
        assert_eq!((received.src, received.dst), (conn_data.src, conn_data.dst));

        let mut packet = kcp_packet(2, false, b"data");
        attach_source_peer(&mut packet, 2).unwrap();
        assert_eq!(KcpPacket::from(packet).payload(), b"data");

        // An unknown field that lacks as many bytes as our field has.
        let mut payload = conn_data.encode_to_vec();
        payload.extend_from_slice(&[0x7a, 2]);
        assert!(attach_source_peer(&mut kcp_packet(2, true, &payload), 2).is_err());

        assert!(attach_source_peer(&mut kcp_packet(2, true, &[]), 3).is_err());
        assert!(attach_source_peer(&mut bytes::BytesMut::from(&[0; 4][..]), 0).is_err());
    }
}
