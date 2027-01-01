use std::{
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use dashmap::DashMap;
use futures::{StreamExt, TryStreamExt};
use prost::Message;
use tokio::task::JoinSet;

use crate::{
    foundation::{
        small_map_shard_amount,
        stats::{ArcRpcMetrics, RpcMetricLabels, RpcMetricsProvider},
        task::reap_joinset_background,
    },
    proto::{
        common::{self, RpcCompressionInfo, RpcPacket, RpcRequest, RpcResponse, TunnelInfo},
        rpc_types::error::Result,
    },
    rpc::packet::BuildRpcPacketArgs,
    tunnel::{
        Tunnel, ZCPacketStream,
        mpsc::{MpscTunnel, MpscTunnelSender},
    },
};

use super::{
    Transport, create_rpc_tunnel_pair,
    dispatch::dispatch_request,
    packet::{
        PacketMerger, accepted_compression_algo, build_rpc_packet, compress_packet,
        decompress_packet,
    },
    service_registry::ServiceRegistry,
};

tokio::task_local! {
    // Scope the advertisement to dispatch, including nested calls. Only the
    // route session that accepted the request can retain it for a reverse RPC.
    static REQUEST_ACCEPTS: (u32, u32, common::CompressionAlgoPb);
}

pub(crate) fn request_accepts_zstd(from: u32, to: u32) -> bool {
    REQUEST_ACCEPTS
        .try_with(|v| *v == (from, to, common::CompressionAlgoPb::Zstd))
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PacketMergerKey {
    from_peer_id: crate::config::PeerId,
    transaction_id: i64,
}

pub struct Server {
    registry: Arc<ServiceRegistry>,
    mpsc: Mutex<Option<MpscTunnel<Box<dyn Tunnel>>>>,
    transport: Mutex<Transport>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    handler_tasks: Arc<Mutex<JoinSet<()>>>,
    stopped: Arc<AtomicBool>,
    packet_mergers: Arc<DashMap<PacketMergerKey, PacketMerger>>,
    metrics: Option<ArcRpcMetrics>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub fn new() -> Self {
        Server::new_with_registry(Arc::new(ServiceRegistry::new()))
    }

    pub fn new_with_registry(registry: Arc<ServiceRegistry>) -> Self {
        let (ring_a, ring_b) = create_rpc_tunnel_pair();

        Self {
            registry,
            mpsc: Mutex::new(Some(MpscTunnel::new(ring_a, None))),
            transport: Mutex::new(MpscTunnel::new(ring_b, None)),
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            handler_tasks: Arc::new(Mutex::new(JoinSet::new())),
            stopped: Arc::new(AtomicBool::new(false)),
            packet_mergers: Arc::new(DashMap::with_shard_amount(small_map_shard_amount())),
            metrics: None,
        }
    }

    pub fn new_with_registry_and_stats_manager<T>(
        registry: Arc<ServiceRegistry>,
        stats_manager: T,
    ) -> Self
    where
        T: RpcMetricsProvider,
    {
        let mut server = Self::new_with_registry(registry);
        server.metrics = stats_manager.into_rpc_metrics();
        server
    }

    pub fn new_with_registry_and_metrics(
        registry: Arc<ServiceRegistry>,
        metrics: ArcRpcMetrics,
    ) -> Self {
        let mut server = Self::new_with_registry(registry);
        server.metrics = Some(metrics);
        server
    }

    pub fn registry(&self) -> &ServiceRegistry {
        &self.registry
    }

    pub fn get_transport_sink(&self) -> MpscTunnelSender {
        self.transport.lock().unwrap().get_sink()
    }

    pub fn get_transport_stream(&self) -> Pin<Box<dyn ZCPacketStream>> {
        self.transport.lock().unwrap().get_stream()
    }

    pub fn run(&self) {
        self.run_with_tunnel_info(None);
    }

    pub(crate) fn run_with_tunnel_info(&self, tunnel_info: Option<TunnelInfo>) {
        self.stopped.store(false, Ordering::Relaxed);
        let handler_tasks = self.handler_tasks.clone();
        self.tasks.lock().unwrap().spawn(reap_joinset_background(
            Arc::downgrade(&handler_tasks),
            "rpc server handlers",
        ));

        let mpsc = self.mpsc.lock().unwrap().take().unwrap();

        let packet_merges = self.packet_mergers.clone();
        let reg = self.registry.clone();
        let tunnel_info = tunnel_info.or_else(|| mpsc.tunnel_info());
        let metrics = self.metrics.clone();
        let handler_tasks_weak = Arc::downgrade(&handler_tasks);
        let stopped = self.stopped.clone();
        self.tasks.lock().unwrap().spawn(async move {
            let mut mpsc = mpsc;
            let mut rx = mpsc
                .get_stream()
                .map_ok(|packet| {
                    futures::stream::iter(
                        packet.into_batch().map(Ok::<_, crate::tunnel::TunnelError>),
                    )
                })
                .try_flatten();

            while let Some(packet) = rx.next().await {
                let packet = match packet {
                    Err(err) => {
                        tracing::error!(?err, "Failed to receive packet");
                        continue;
                    }
                    Ok(packet) => packet,
                };
                let sender = packet
                    .peer_manager_header()
                    .map(|header| header.from_peer_id.get());
                let packet = match common::RpcPacket::decode(packet.payload()) {
                    Err(err) => {
                        tracing::error!(?err, "Failed to decode packet");
                        continue;
                    }
                    Ok(packet) => packet,
                };

                if !packet.is_request {
                    tracing::warn!(?packet, "Received non-request packet");
                    continue;
                }

                // Everything below, including the reassembly of fragments, identifies the
                // caller by this id. Only the packet header has been authenticated.
                if sender != Some(packet.from_peer) {
                    tracing::warn!(
                        ?sender,
                        from_peer = packet.from_peer,
                        "drop rpc request that names another sender"
                    );
                    continue;
                }

                let key = PacketMergerKey {
                    from_peer_id: packet.from_peer,
                    transaction_id: packet.transaction_id,
                };

                tracing::trace!(?key, ?packet, "Received request packet");

                let ret = packet_merges.entry(key.clone()).or_default().feed(packet);

                match ret {
                    Ok(Some(packet)) => {
                        packet_merges.remove(&key);
                        let Some(handler_tasks) = handler_tasks_weak.upgrade() else {
                            tracing::error!("rpc server handler task set is dropped");
                            return;
                        };
                        let mut handler_tasks = handler_tasks.lock().unwrap();
                        if stopped.load(Ordering::Relaxed) {
                            return;
                        }
                        handler_tasks.spawn(Self::handle_rpc(
                            mpsc.get_sink(),
                            packet,
                            reg.clone(),
                            tunnel_info.clone(),
                            metrics.clone(),
                        ));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::error!("Failed to feed packet to merger, {}", err);
                    }
                }
            }
        });

        let packet_mergers = self.packet_mergers.clone();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                crate::foundation::time::sleep(crate::foundation::time::Duration::from_secs(5))
                    .await;
                packet_mergers.retain(|_, v| v.last_updated().elapsed().as_secs() < 10);
                packet_mergers.shrink_to_fit();
            }
        });
    }

    async fn handle_rpc_request(
        packet: RpcPacket,
        descriptor: common::RpcDescriptor,
        reg: Arc<ServiceRegistry>,
        tunnel_info: Option<TunnelInfo>,
    ) -> Result<Bytes> {
        let caller_peer_id = packet.from_peer;
        let body = if let Some(compression_info) = packet.compression_info {
            decompress_packet(
                compression_info.algo.try_into().unwrap_or_default(),
                &packet.body,
            )
            .await?
        } else {
            packet.body
        };
        let rpc_request = RpcRequest::decode(Bytes::from(body))?;
        let accepted = packet.compression_info.unwrap_or_default().accepted_algo();
        REQUEST_ACCEPTS
            .scope(
                (caller_peer_id, packet.to_peer, accepted),
                dispatch_request(
                    reg.as_ref(),
                    descriptor,
                    rpc_request,
                    tunnel_info,
                    caller_peer_id,
                ),
            )
            .await
    }

    async fn handle_rpc(
        sender: MpscTunnelSender,
        packet: RpcPacket,
        reg: Arc<ServiceRegistry>,
        tunnel_info: Option<TunnelInfo>,
        metrics: Option<ArcRpcMetrics>,
    ) {
        let from_peer = packet.from_peer;
        let to_peer = packet.to_peer;
        let transaction_id = packet.transaction_id;
        let trace_id = packet.trace_id;
        let Some(desc) = packet.descriptor.clone() else {
            tracing::warn!("received RPC request without a descriptor");
            return;
        };
        let method_name = reg.get_method_name(&desc).unwrap_or("<Nil>".to_owned());
        let labels = RpcMetricLabels {
            network_name: desc.domain_name.clone(),
            src_peer_id: from_peer,
            dst_peer_id: to_peer,
            service_name: desc.service_name.clone(),
            method_name,
        };

        if let Some(metrics) = &metrics {
            metrics.server_rx(&labels);
        }

        let mut resp_msg = RpcResponse::default();
        let now = std::time::Instant::now();

        let compression_info = packet.compression_info;
        let resp_bytes = Self::handle_rpc_request(packet, desc.clone(), reg, tunnel_info).await;

        match &resp_bytes {
            Ok(r) => {
                resp_msg.response = r.clone().into();
                if let Some(metrics) = &metrics {
                    metrics.server_tx(&labels, now.elapsed().as_millis() as u64);
                }
            }
            Err(err) => {
                resp_msg.error = Some(err.into());
                if let Some(metrics) = &metrics {
                    metrics.server_error(
                        &labels,
                        Some(format!("{:?}", err)),
                        now.elapsed().as_millis() as u64,
                    );
                }
            }
        };
        resp_msg.runtime_us = now.elapsed().as_micros() as u64;

        let (compressed_resp, algo) = compress_packet(
            compression_info.unwrap_or_default().accepted_algo(),
            &resp_msg.encode_to_vec(),
        )
        .await
        .unwrap();

        let packets = build_rpc_packet(BuildRpcPacketArgs {
            from_peer: to_peer,
            to_peer: from_peer,
            rpc_desc: desc,
            transaction_id,
            is_req: false,
            content: &compressed_resp,
            trace_id,
            compression_info: RpcCompressionInfo {
                algo: algo.into(),
                accepted_algo: accepted_compression_algo().into(),
            },
        });
        if let Err(err) = sender.send(crate::packet::ZCPacket::batch(packets)).await {
            tracing::error!(?err, "Failed to send response packet");
        }
    }

    pub fn close(&self) {
        self.transport.lock().unwrap().close();
    }

    pub async fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.close();
        let (mut tasks, mut handler_tasks) = {
            let mut task_slot = self.tasks.lock().unwrap();
            let mut handler_task_slot = self.handler_tasks.lock().unwrap();
            (
                std::mem::replace(&mut *task_slot, JoinSet::new()),
                std::mem::replace(&mut *handler_task_slot, JoinSet::new()),
            )
        };
        tasks.abort_all();
        handler_tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        while handler_tasks.join_next().await.is_some() {}
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::Server;

    impl Server {
        #[doc(hidden)]
        pub fn inflight_count(&self) -> usize {
            self.packet_mergers.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        proto::{
            peer_rpc::{
                GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc,
                PeerCenterRpcClientFactory, PeerCenterRpcServer, ReportPeersRequest,
                ReportPeersResponse,
            },
            rpc_types::controller::{BaseController, Controller as _},
        },
        rpc::client::Client,
    };

    use super::*;

    #[tokio::test]
    async fn compression_advertisement_is_scoped_to_the_request_pair() {
        use common::CompressionAlgoPb::{None, Zstd};
        assert!(!request_accepts_zstd(1, 2));
        REQUEST_ACCEPTS
            .scope((1, 2, Zstd), async {
                assert!(request_accepts_zstd(1, 2));
                assert!(!request_accepts_zstd(2, 1));
                assert!(!request_accepts_zstd(1, 3));
                REQUEST_ACCEPTS
                    .scope((1, 2, None), async {
                        assert!(!request_accepts_zstd(1, 2));
                    })
                    .await;
                assert!(request_accepts_zstd(1, 2));
            })
            .await;
        assert!(!request_accepts_zstd(1, 2));
    }

    #[derive(Clone)]
    struct CallerRecorder(Arc<Mutex<Vec<Option<u32>>>>);

    #[async_trait::async_trait]
    impl PeerCenterRpc for CallerRecorder {
        type Controller = BaseController;

        async fn report_peers(
            &self,
            ctrl: BaseController,
            _: ReportPeersRequest,
        ) -> Result<ReportPeersResponse> {
            self.0.lock().unwrap().push(ctrl.caller_peer_id());
            Ok(Default::default())
        }

        async fn get_global_peer_map(
            &self,
            _: BaseController,
            _: GetGlobalPeerMapRequest,
        ) -> Result<GetGlobalPeerMapResponse> {
            Ok(Default::default())
        }
    }

    #[tokio::test]
    async fn caller_is_the_sender_of_the_packet() {
        let server = Server::new();
        let callers = Arc::new(Mutex::new(Vec::new()));
        server.registry().register(
            PeerCenterRpcServer::new(CallerRecorder(callers.clone())),
            "net",
        );
        server.run();
        let client = Client::new();
        client.run();

        let mut requests = client.get_transport_stream();
        let sink = server.get_transport_sink();
        let mut responses = server.get_transport_stream();
        let call = |from_peer_id| {
            let stub = client.scoped_client::<PeerCenterRpcClientFactory<BaseController>>(
                from_peer_id,
                2,
                "net".to_owned(),
            );
            async move {
                stub.report_peers(BaseController::default(), ReportPeersRequest::default())
                    .await
            }
        };

        // The body names peer 1, but the packet comes from peer 3.
        let forward_requests = async {
            let mut packet = requests.next().await.unwrap().unwrap();
            packet
                .mut_peer_manager_header()
                .unwrap()
                .from_peer_id
                .set(3);
            sink.send(packet).await.unwrap();
            let packet = requests.next().await.unwrap().unwrap();
            sink.send(packet).await.unwrap();
            responses.next().await.unwrap().unwrap()
        };
        let response = tokio::select! {
            response = forward_requests => response,
            _ = async { tokio::join!(call(1), call(4)) } => unreachable!("no response is delivered"),
        };
        let response = RpcPacket::decode(response.payload()).unwrap();
        assert_eq!(response.to_peer, 4);
        assert_eq!(*callers.lock().unwrap(), [Some(4)]);
        server.stop().await;
    }
}
