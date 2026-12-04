use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use kcp_sys::{
    endpoint::{ConnId, KcpEndpoint, KcpPacketReceiver},
    ffi_safe::KcpConfig,
    packet_def::KcpPacket,
    stream::KcpStream,
};
use prost::Message;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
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

/// Propagates a full close as a reset instead of leaving the peer half-open.
struct KcpProxyStream {
    inner: KcpStream,
    endpoint: Arc<KcpEndpoint>,
    conn_id: ConnId,
    read_eof: bool,
    write_shutdown: bool,
}

impl KcpProxyStream {
    fn new(inner: KcpStream, endpoint: Arc<KcpEndpoint>) -> Self {
        Self {
            conn_id: inner.conn_id(),
            inner,
            endpoint,
            read_eof: false,
            write_shutdown: false,
        }
    }
}

impl AsyncRead for KcpProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let remaining = buf.remaining();
        let ret = Pin::new(&mut self.inner).poll_read(cx, buf);
        if remaining > 0 && buf.remaining() == remaining && matches!(ret, Poll::Ready(Ok(()))) {
            self.read_eof = true;
        }
        ret
    }
}

impl AsyncWrite for KcpProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        let ret = Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(ret, Poll::Ready(Ok(()))) {
            self.write_shutdown = true;
        }
        ret
    }
}

impl Drop for KcpProxyStream {
    fn drop(&mut self) {
        if self.read_eof && self.write_shutdown {
            return;
        }
        let endpoint = self.endpoint.clone();
        let conn_id = self.conn_id;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                endpoint.reset_connection(conn_id).await;
            });
        }
    }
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

async fn connect_kcp_source(
    kcp_endpoint: Arc<KcpEndpoint>,
    my_peer_id: u32,
    dst_peer_id: u32,
    src: SocketAddr,
    dst: SocketAddr,
) -> anyhow::Result<KcpProxyStream> {
    let conn_data = KcpConnData {
        src: Some(src.into()),
        dst: Some(dst.into()),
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

                let stream = KcpStream::new(&kcp_endpoint, conn_id)
                    .context("failed to create kcp stream")?;
                Ok::<_, anyhow::Error>(KcpProxyStream::new(stream, kcp_endpoint))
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

    #[tracing::instrument(ret, skip(destination_ingress, kcp_endpoint))]
    async fn handle_one_in_stream(
        kcp_stream: KcpStream,
        destination_ingress: WrappedTransportDestinationIngress,
        kcp_endpoint: Arc<KcpEndpoint>,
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
                src: src_socket,
                dst: dst_socket,
                initial_acl_packet_size: conn_data.len(),
                stream: Box::new(KcpProxyStream::new(kcp_stream, kcp_endpoint)),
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
                        let kcp_endpoint = kcp_endpoint.clone();
                        streams.spawn(async move {
                            let _ = Self::handle_one_in_stream(
                                stream,
                                destination_ingress,
                                kcp_endpoint,
                            )
                            .await;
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
        _from_peer_id: u32,
        payload: Bytes,
    ) -> anyhow::Result<()> {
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
            .send(KcpPacket::from(bytes::BytesMut::from(payload)))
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn endpoint_pair() -> (Arc<KcpEndpoint>, Arc<KcpEndpoint>, JoinSet<()>) {
        let mut client = create_kcp_endpoint();
        client.run().await;
        let client_input = client.input_sender();
        let mut client_output = client.output_receiver().unwrap();
        let client = Arc::new(client);

        let mut server = create_kcp_endpoint();
        server.run().await;
        let server_input = server.input_sender();
        let mut server_output = server.output_receiver().unwrap();
        let server = Arc::new(server);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Some(packet) = client_output.recv().await {
                if server_input.send(packet).await.is_err() {
                    break;
                }
            }
        });
        tasks.spawn(async move {
            while let Some(packet) = server_output.recv().await {
                if client_input.send(packet).await.is_err() {
                    break;
                }
            }
        });
        (client, server, tasks)
    }

    async fn connected_streams() -> (KcpProxyStream, KcpProxyStream, JoinSet<()>) {
        let (client, server, tasks) = endpoint_pair().await;
        let (connected, accepted) = tokio::join!(
            client.connect(Duration::from_secs(1), 1, 2, Bytes::new()),
            server.accept()
        );
        let id = connected.unwrap();
        assert_eq!(id, accepted.unwrap());
        let client = KcpProxyStream::new(KcpStream::new(&client, id).unwrap(), client);
        let server = KcpProxyStream::new(KcpStream::new(&server, id).unwrap(), server);
        (client, server, tasks)
    }

    #[tokio::test]
    async fn dropping_incomplete_stream_resets_the_peer() {
        let (client, mut server, _tasks) = connected_streams().await;
        drop(client);

        let error = tokio::time::timeout(Duration::from_secs(1), server.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn completed_half_close_preserves_the_response() {
        let (mut client, mut server, _tasks) = connected_streams().await;
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);

        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");

        assert!(client.read_eof && client.write_shutdown);
        assert!(server.read_eof && server.write_shutdown);
    }

    #[tokio::test]
    async fn dropping_stream_with_unread_data_reclaims_both_endpoints() {
        let (client, mut server, _tasks) = connected_streams().await;
        let id = client.conn_id;
        let client_endpoint = client.endpoint.clone();
        let server_endpoint = server.endpoint.clone();

        // Leave the response queued on the client side, then discard it.
        server.write_all(b"queued response").await.unwrap();
        drop(client);

        let error = tokio::time::timeout(Duration::from_secs(1), server.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        drop(server);

        tokio::time::timeout(Duration::from_secs(5), async {
            while client_endpoint.conn_data(&id).is_some()
                || server_endpoint.conn_data(&id).is_some()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reset connection state was not reclaimed");
    }

    #[tokio::test]
    async fn dropping_both_ends_concurrently_reclaims_both_endpoints() {
        let (client, server, _tasks) = connected_streams().await;
        let id = client.conn_id;
        let client_endpoint = client.endpoint.clone();
        let server_endpoint = server.endpoint.clone();

        drop(client);
        drop(server);

        tokio::time::timeout(Duration::from_secs(5), async {
            while client_endpoint.conn_data(&id).is_some()
                || server_endpoint.conn_data(&id).is_some()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("concurrently reset connection state was not reclaimed");
    }
}
