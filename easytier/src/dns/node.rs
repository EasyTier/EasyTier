use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use easytier_core::connectivity::protocol::raw::TcpTunnelListener;
use easytier_core::instance::CorePacketPlane;
use easytier_core::socket::tcp::TcpBindOptions;
use easytier_core::socket::{NetNamespace, SocketContext};
use educe::Educe;
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::instrument;
use url::Url;
use uuid::Uuid;

use crate::common::global_ctx::{ArcGlobalCtx, EventBusSubscriber, GlobalCtxEvent};
use crate::common::netns::NetNS;
use crate::dns::peer_mgr::DnsPeerMgr;
use crate::dns::server::DnsServer;
use crate::dns::{
    DNS_NODE_HEARTBEAT_INTERVAL, DNS_NODE_RECONCILE_INTERVAL, DNS_PEER_REFRESH_ATTEMPTS,
    DNS_PEER_REFRESH_BACKOFF, DNS_SERVER_ELECTION_INTERVAL, DNS_SERVER_RPC_ADDR,
};
use crate::host_runtime::native_host_runtime;
use crate::instance::runtime_host::TunNicState;
use crate::proto::dns::{DnsNodeMgrRpcClientFactory, HeartbeatRequest};
use crate::proto::rpc::standalone::{
    RuntimeRpcClient, RuntimeRpcListener, StandAloneServer, runtime_rpc_dialer,
};
use crate::proto::rpc_types::controller::BaseController;
use crate::utils::task::CancellableTask;

fn dns_rpc_listener(rpc_addr: &Url, net_ns: &NetNS) -> RuntimeRpcListener {
    let local_addr: SocketAddr = format!(
        "{}:{}",
        rpc_addr.host_str().expect("DNS RPC URL must have host"),
        rpc_addr.port().expect("DNS RPC URL must have port"),
    )
    .parse()
    .expect("DNS RPC URL must resolve to a literal SocketAddr");
    let context = SocketContext::default().with_netns(net_ns.name().map(NetNamespace::new));
    let bind = TcpBindOptions::default()
        .with_context(context)
        .with_local_addr(Some(local_addr))
        .with_only_v6(local_addr.is_ipv6())
        .with_need_protect(false);
    TcpTunnelListener::new_with_bind(local_addr, bind, native_host_runtime())
}

fn dns_rpc_client(rpc_addr: Url, net_ns: &NetNS) -> RuntimeRpcClient {
    let context = SocketContext::default().with_netns(net_ns.name().map(NetNamespace::new));
    let bind = TcpBindOptions::default()
        .with_context(context)
        .with_need_protect(false);
    RuntimeRpcClient::new(runtime_rpc_dialer(rpc_addr).with_bind(bind))
}

#[derive(Educe, Clone)]
#[educe(Debug)]
struct DnsNodeRuntime {
    rpc_addr: Url,
    mgr: DnsPeerMgr,
    #[educe(Debug(ignore))]
    tun: TunNicState,
    #[educe(Debug(ignore))]
    packet_plane: Arc<CorePacketPlane>,
    global_ctx: ArcGlobalCtx,
    elect: Arc<Notify>,
    heartbeat_now: Arc<Notify>,
}

impl DnsNodeRuntime {
    fn id(&self) -> Uuid {
        self.global_ctx.get_id()
    }

    fn enabled(&self) -> bool {
        !self
            .global_ctx
            .config
            .get_dns()
            .is_some_and(|dns| dns.disabled)
    }

    /// Serves while the config enables DNS. A patch that disables it ends
    /// `run`; any later event that finds it enabled again restarts serving.
    async fn supervise(self, token: CancellationToken) {
        loop {
            // Subscribe before checking, so no patch slips in between.
            let mut subscriber = self.global_ctx.subscribe();
            if self.enabled() {
                let serving = token.child_token();
                self.mgr.register();
                self.elect.notify_one();
                tokio::join!(
                    self.run_election(serving.clone()),
                    self.run(serving, subscriber)
                );
                self.mgr.unregister();
                if token.is_cancelled() {
                    return;
                }
                continue;
            }
            loop {
                tokio::select! {
                    _ = token.cancelled() => return,
                    event = subscriber.recv() => match event {
                        Err(broadcast::error::RecvError::Closed) => return,
                        _ if self.enabled() => break,
                        _ => {}
                    }
                }
            }
        }
    }

    #[instrument(skip_all, name = "DnsNode election loop")]
    async fn run_election(&self, token: CancellationToken) {
        let mut election_interval = interval(DNS_SERVER_ELECTION_INTERVAL);
        election_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        election_interval.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = token.cancelled() => {
                    tracing::info!("DnsNode received shutdown signal, exiting election loop");
                    break;
                }
                _ = self.elect.notified() => {}
                _ = election_interval.tick() => {}
            }

            tracing::info!("trying to become DNS server");

            let mut rpc =
                StandAloneServer::new(dns_rpc_listener(&self.rpc_addr, &self.global_ctx.net_ns));

            if rpc.serve().await.is_err() {
                // Another node already owns the address — that's fine.
                tracing::info!(
                    "failed to bind RPC server, another node might have won the election"
                );
                continue;
            }

            tracing::info!("won DNS server election, starting DnsServer");

            let server = Arc::new(DnsServer::new(
                self.packet_plane.clone(),
                self.global_ctx.clone(),
                self.tun.clone(),
            ));
            server.register(&rpc);
            self.heartbeat_now.notify_one();
            server.run(token.child_token()).await;

            tracing::warn!("DnsServer exited, will retry election");
        }
    }

    #[instrument(skip_all, name = "DnsNode main loop")]
    async fn run(&self, token: CancellationToken, mut subscriber: EventBusSubscriber) {
        let mut rpc = dns_rpc_client(self.rpc_addr.clone(), &self.global_ctx.net_ns);

        let mut heartbeat = HeartbeatRequest {
            id: Some(self.id().into()),
            ..Default::default()
        };

        let mut heartbeat_interval = interval(DNS_NODE_HEARTBEAT_INTERVAL);
        heartbeat_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut reconcile_interval = interval(DNS_NODE_RECONCILE_INTERVAL);
        reconcile_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut tasks = JoinSet::new();

        loop {
            tokio::select! {
                biased;

                _ = token.cancelled() => {
                    tracing::info!("DnsNode received shutdown signal, exiting main loop");
                    break;
                }

                _ = self.heartbeat_now.notified() => {
                    if let Err(error) = self.heartbeat(&mut rpc, &mut heartbeat).await {
                        tracing::error!(?error, "heartbeat failed");
                        self.elect.notify_one();
                    }
                }

                _ = heartbeat_interval.tick() => {
                    if let Err(error) = self.heartbeat(&mut rpc, &mut heartbeat).await {
                        tracing::error!(?error, "heartbeat failed");
                        self.elect.notify_one();
                    }
                }

                _ = reconcile_interval.tick() => {
                    let mgr = self.mgr.clone();
                    tasks.spawn(async move {
                        mgr.reconcile().await;
                    });
                }

                event = subscriber.recv() => {
                    match event {
                        Ok(GlobalCtxEvent::PeerInfoUpdated(peer_ids)) => {
                            for peer_id in peer_ids {
                                let mgr = self.mgr.clone();
                                tasks.spawn(async move {
                                    if let Err(error) = mgr.refresh(peer_id, DNS_PEER_REFRESH_ATTEMPTS, DNS_PEER_REFRESH_BACKOFF).await {
                                        tracing::error!(?error, ?peer_id, "failed to refresh peer");
                                    }
                                });
                            }
                            continue;
                        }
                        Ok(
                            GlobalCtxEvent::DhcpIpv4Changed(..)
                            | GlobalCtxEvent::DhcpIpv4Conflicted(..)
                            | GlobalCtxEvent::DhcpIpv6Changed(..)
                            | GlobalCtxEvent::DhcpIpv6Conflicted(..)
                            | GlobalCtxEvent::PublicIpv6Changed(..),
                        ) => {
                            tracing::info!(?event, "ip change detected, rebuilding snapshot");
                        }
                        #[cfg(feature = "management")]
                        Ok(GlobalCtxEvent::ConfigPatched(patch)) => {
                            tracing::info!(?patch, "config change detected, rebuilding snapshot");
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!("event listener lagged, skipped {n} events, rebuilding snapshot");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            tracing::info!("event bus closed");
                            break;
                        }
                        _ => continue,
                    }

                    if !self.enabled() {
                        tracing::info!("DNS disabled, stopping DnsNode");
                        token.cancel();
                        continue;
                    }
                    self.mgr.dirty.mark();
                }

                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::error!(?error, "refresh task panicked");
                    }
                }
            }
        }
    }

    async fn heartbeat(
        &self,
        rpc: &mut RuntimeRpcClient,
        heartbeat: &mut HeartbeatRequest,
    ) -> anyhow::Result<()> {
        let with_snapshot = heartbeat.snapshot.is_none() || self.mgr.dirty.reset();
        if with_snapshot {
            heartbeat.update(self.mgr.snapshot());
        }
        let request = if with_snapshot {
            heartbeat.clone()
        } else {
            HeartbeatRequest {
                id: heartbeat.id,
                digest: heartbeat.digest.clone(),
                snapshot: None,
            }
        };

        let client = rpc
            .scoped_client::<DnsNodeMgrRpcClientFactory<BaseController>>("".to_string())
            .await?;

        let response = client.heartbeat(BaseController::default(), request).await?;
        if response.resync {
            tracing::trace!("resync requested by server, sending full snapshot");
            client
                .heartbeat(BaseController::default(), heartbeat.clone())
                .await?;
        }

        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct DnsNode {
    runtime: DnsNodeRuntime,
    task: Option<CancellableTask>,
}

impl DnsNode {
    pub fn new(
        packet_plane: Arc<CorePacketPlane>,
        global_ctx: ArcGlobalCtx,
        tun: TunNicState,
    ) -> Self {
        let runtime = DnsNodeRuntime {
            rpc_addr: DNS_SERVER_RPC_ADDR.clone(),
            mgr: DnsPeerMgr::new(packet_plane.clone(), global_ctx.clone()),
            tun,
            packet_plane,
            global_ctx,
            elect: Default::default(),
            heartbeat_now: Default::default(),
        };

        Self {
            runtime,
            task: None,
        }
    }

    pub fn start(&mut self) {
        let runtime = self.runtime.clone();
        self.task
            .replace(CancellableTask::spawn(|token| runtime.supervise(token)));
    }

    pub async fn stop(&mut self) -> io::Result<()> {
        self.runtime.mgr.unregister();
        let Some(task) = self.task.take() else {
            return Ok(());
        };
        task.stop(None).await
    }
}

impl Drop for DnsNode {
    fn drop(&mut self) {
        self.runtime.mgr.unregister();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use easytier_core::{config::toml::TomlConfig, process_runtime::CoreProcessRuntime};
    use tokio::sync::Mutex;
    use tokio::time::sleep;

    use super::*;
    use crate::instance::test_instance::TestInstance;
    #[cfg(feature = "management")]
    use crate::proto::api::config::InstanceConfigPatch;
    use crate::proto::dns::{DnsNodeMgrRpc, DnsNodeMgrRpcServer, HeartbeatResponse};
    use crate::proto::rpc_types;
    use crate::tunnel::common::tests::wait_for_condition;

    #[derive(Debug)]
    struct RecordingDnsNodeMgr {
        requests: Mutex<Vec<HeartbeatRequest>>,
        resync_on_first: AtomicBool,
    }

    impl RecordingDnsNodeMgr {
        fn new(resync_on_first: bool) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                resync_on_first: AtomicBool::new(resync_on_first),
            }
        }

        async fn recorded_requests(&self) -> Vec<HeartbeatRequest> {
            self.requests.lock().await.clone()
        }
    }

    #[async_trait::async_trait]
    impl DnsNodeMgrRpc for RecordingDnsNodeMgr {
        type Controller = BaseController;

        async fn heartbeat(
            &self,
            _: Self::Controller,
            input: HeartbeatRequest,
        ) -> rpc_types::error::Result<HeartbeatResponse> {
            let mut requests = self.requests.lock().await;
            requests.push(input);
            let is_first = requests.len() == 1;
            let resync = is_first && self.resync_on_first.load(Ordering::Relaxed);
            if is_first {
                self.resync_on_first.store(false, Ordering::Relaxed);
            }
            Ok(HeartbeatResponse { resync })
        }
    }

    /// Points the runtime at a loopback port nobody listens on, so heartbeats
    /// fail fast and never reach a DNS server elected by a concurrent test.
    async fn build_test_runtime() -> (TestInstance, DnsNodeRuntime) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("failed to reserve a loopback port")
            .port();
        let instance = TestInstance::new_with_process_runtime(
            TomlConfig::default(),
            CoreProcessRuntime::new(),
        );
        let packet_plane = instance.get_core_instance().packet_plane();
        let global_ctx = instance.get_global_ctx();
        let runtime = DnsNodeRuntime {
            rpc_addr: Url::parse(&format!("tcp://127.0.0.1:{port}")).unwrap(),
            mgr: DnsPeerMgr::new(packet_plane.clone(), global_ctx.clone()),
            tun: TunNicState::empty(),
            packet_plane,
            global_ctx,
            elect: Default::default(),
            heartbeat_now: Default::default(),
        };
        (instance, runtime)
    }

    async fn start_recording_rpc_server(
        rpc_addr: Url,
        resync_on_first: bool,
    ) -> anyhow::Result<(
        Arc<RecordingDnsNodeMgr>,
        StandAloneServer<RuntimeRpcListener>,
    )> {
        let mgr = Arc::new(RecordingDnsNodeMgr::new(resync_on_first));
        let mut server = StandAloneServer::new(dns_rpc_listener(&rpc_addr, &NetNS::new(None)));
        server
            .registry()
            .register(DnsNodeMgrRpcServer::new_arc(mgr.clone()), "");
        server.serve().await?;
        sleep(Duration::from_millis(50)).await;
        Ok((mgr, server))
    }

    #[tokio::test]
    async fn heartbeat_first_send_includes_snapshot() {
        let rpc_addr = Url::parse(&format!("tcp://127.0.0.1:{}", 49851)).unwrap();
        let (_mgr, server) = start_recording_rpc_server(rpc_addr.clone(), false)
            .await
            .unwrap();
        let (_instance, node) = build_test_runtime().await;

        let mut rpc = dns_rpc_client(rpc_addr, &node.global_ctx.net_ns);
        let mut heartbeat = HeartbeatRequest {
            id: Some(node.id().into()),
            ..Default::default()
        };

        node.heartbeat(&mut rpc, &mut heartbeat).await.unwrap();

        drop(server);
        sleep(Duration::from_millis(50)).await;

        assert!(heartbeat.snapshot.is_some());
        assert!(!heartbeat.digest.is_empty());
    }

    #[tokio::test]
    async fn heartbeat_clean_send_digest_only() {
        let rpc_addr = Url::parse(&format!("tcp://127.0.0.1:{}", 49852)).unwrap();
        let (mgr, server) = start_recording_rpc_server(rpc_addr.clone(), false)
            .await
            .unwrap();
        let (_instance, node) = build_test_runtime().await;

        let mut rpc = dns_rpc_client(rpc_addr, &node.global_ctx.net_ns);
        let mut heartbeat = HeartbeatRequest {
            id: Some(node.id().into()),
            ..Default::default()
        };

        node.heartbeat(&mut rpc, &mut heartbeat).await.unwrap();
        let _ = node.mgr.dirty.reset();
        node.heartbeat(&mut rpc, &mut heartbeat).await.unwrap();

        let requests = mgr.recorded_requests().await;
        drop(server);
        sleep(Duration::from_millis(50)).await;

        assert_eq!(requests.len(), 2);
        assert!(requests[0].snapshot.is_some());
        assert!(requests[1].snapshot.is_none());
        assert_eq!(requests[0].digest, requests[1].digest);
    }

    #[tokio::test]
    async fn heartbeat_dirty_forces_full_snapshot() {
        let rpc_addr = Url::parse(&format!("tcp://127.0.0.1:{}", 49853)).unwrap();
        let (mgr, server) = start_recording_rpc_server(rpc_addr.clone(), false)
            .await
            .unwrap();
        let (_instance, node) = build_test_runtime().await;

        let mut rpc = dns_rpc_client(rpc_addr, &node.global_ctx.net_ns);
        let mut heartbeat = HeartbeatRequest {
            id: Some(node.id().into()),
            ..Default::default()
        };

        node.heartbeat(&mut rpc, &mut heartbeat).await.unwrap();
        node.mgr.dirty.mark();
        node.heartbeat(&mut rpc, &mut heartbeat).await.unwrap();

        let requests = mgr.recorded_requests().await;
        drop(server);
        sleep(Duration::from_millis(50)).await;

        assert_eq!(requests.len(), 2);
        assert!(requests[0].snapshot.is_some());
        assert!(requests[1].snapshot.is_some());
    }

    #[tokio::test]
    async fn heartbeat_resync_triggers_second_send() {
        let rpc_addr = Url::parse(&format!("tcp://127.0.0.1:{}", 49854)).unwrap();
        let (mgr, server) = start_recording_rpc_server(rpc_addr.clone(), true)
            .await
            .unwrap();
        let (_instance, node) = build_test_runtime().await;

        let mut rpc = dns_rpc_client(rpc_addr, &node.global_ctx.net_ns);
        let mut heartbeat = HeartbeatRequest {
            id: Some(node.id().into()),
            ..Default::default()
        };

        node.heartbeat(&mut rpc, &mut heartbeat).await.unwrap();

        let requests = mgr.recorded_requests().await;
        drop(server);
        sleep(Duration::from_millis(50)).await;

        assert_eq!(requests.len(), 2);
        assert!(requests[0].snapshot.is_some());
        assert!(requests[1].snapshot.is_some());
    }

    #[tokio::test]
    async fn run_marks_dirty_on_dhcp_event() {
        let (_instance, node) = build_test_runtime().await;

        let _ = node.mgr.dirty.reset();
        assert!(!node.mgr.dirty.peek());

        let token = CancellationToken::new();
        let handle = tokio::spawn({
            let node = node.clone();
            let token = token.clone();
            async move { node.run(token, node.global_ctx.subscribe()).await }
        });

        sleep(Duration::from_millis(50)).await;
        node.global_ctx
            .issue_event(GlobalCtxEvent::DhcpIpv4Changed(None, None));

        wait_for_condition(async || node.mgr.dirty.peek(), Duration::from_secs(2)).await;

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn run_marks_dirty_on_config_patched_event() {
        let (_instance, node) = build_test_runtime().await;

        let _ = node.mgr.dirty.reset();
        assert!(!node.mgr.dirty.peek());

        let token = CancellationToken::new();
        let handle = tokio::spawn({
            let node = node.clone();
            let token = token.clone();
            async move { node.run(token, node.global_ctx.subscribe()).await }
        });

        sleep(Duration::from_millis(50)).await;
        node.global_ctx
            .issue_event(GlobalCtxEvent::ConfigPatched(InstanceConfigPatch::default()));

        wait_for_condition(async || node.mgr.dirty.peek(), Duration::from_secs(2)).await;

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(feature = "management")]
    #[tokio::test]
    async fn supervise_follows_dns_disabled_patches() {
        let (_instance, node) = build_test_runtime().await;
        let addr = node.rpc_addr.socket_addrs(|| None).unwrap()[0];
        let serving = async || tokio::net::TcpStream::connect(addr).await.is_ok();
        let set_disabled = |disabled: bool| {
            node.global_ctx.config.set_dns(Some(
                easytier_core::config::dns::DnsConfig::try_from(
                    easytier_proto::core_config::DnsConfigRaw {
                        disabled: Some(disabled),
                        ..Default::default()
                    },
                )
                .unwrap(),
            ));
            node.global_ctx
                .issue_event(GlobalCtxEvent::ConfigPatched(InstanceConfigPatch::default()));
        };

        let token = CancellationToken::new();
        let handle = tokio::spawn(node.clone().supervise(token.clone()));
        wait_for_condition(serving, Duration::from_secs(5)).await;

        set_disabled(true);
        wait_for_condition(async || !serving().await, Duration::from_secs(5)).await;

        set_disabled(false);
        wait_for_condition(serving, Duration::from_secs(5)).await;

        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_peer_info_updated_non_self_does_not_mark_dirty() {
        let (_instance, node) = build_test_runtime().await;

        let _ = node.mgr.dirty.reset();
        assert!(!node.mgr.dirty.peek());

        let token = CancellationToken::new();
        let handle = tokio::spawn({
            let node = node.clone();
            let token = token.clone();
            async move { node.run(token, node.global_ctx.subscribe()).await }
        });

        sleep(Duration::from_millis(50)).await;
        node.global_ctx
            .issue_event(GlobalCtxEvent::PeerInfoUpdated(vec![u32::MAX]));
        sleep(Duration::from_millis(200)).await;

        assert!(!node.mgr.dirty.peek());

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_heartbeat_error_notifies_election() {
        let (_instance, node) = build_test_runtime().await;

        let _ = node.mgr.dirty.reset();

        let token = CancellationToken::new();
        let notified = node.elect.notified();
        let handle = tokio::spawn({
            let node = node.clone();
            let token = token.clone();
            async move { node.run(token, node.global_ctx.subscribe()).await }
        });

        tokio::time::timeout(2 * DNS_NODE_HEARTBEAT_INTERVAL, notified)
            .await
            .expect("heartbeat failure should notify election");

        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
    }
}
