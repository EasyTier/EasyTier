use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use crossbeam_utils::atomic::AtomicCell;
use futures::Future;
use std::sync::RwLock;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tracing::Instrument;

use crate::{
    config::PeerId,
    peers::{
        peer_rpc::PeerRpcManager,
        route::{RouteCostCalculator, RouteCostCalculatorInterface},
    },
    proto::{
        core_peer::peer::Route as CoreRoute,
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, GlobalPeerMap, PeerCenterRpc,
            PeerCenterRpcClientFactory, PeerCenterRpcServer, PeerInfoForGlobalMap,
            ReportPeersRequest, ReportPeersResponse,
        },
        rpc_types::{self, controller::BaseController},
    },
};

use super::{Digest, Error, server::PeerCenterServer};

#[async_trait::async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait PeerCenterPeerManagerTrait: Send + Sync + 'static {
    async fn list_peers(&self) -> PeerInfoForGlobalMap;
    fn my_peer_id(&self) -> PeerId;
    fn network_name(&self) -> String;
    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager>;
    async fn list_routes(&self) -> Vec<CoreRoute>;
    fn quality_first(&self) -> bool {
        false
    }
}

enum CenterWait<T> {
    Completed(T),
    Changed,
    TimedOut,
}

async fn watch_center<T, F, C, CF>(
    center: PeerId,
    current_center: C,
    operation: F,
    deadline: Duration,
) -> CenterWait<T>
where
    F: Future<Output = T>,
    C: Fn() -> CF,
    CF: Future<Output = Option<PeerId>>,
{
    tokio::pin!(operation);
    let timer = crate::foundation::time::sleep(deadline);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            value = &mut operation => return CenterWait::Completed(value),
            _ = &mut timer => return CenterWait::TimedOut,
            _ = crate::foundation::time::sleep(Duration::from_millis(250)) => {
                if current_center().await != Some(center) {
                    return CenterWait::Changed;
                }
            }
        }
    }
}

fn retry_delay_ms(quality_first: bool, failures: u32) -> u32 {
    if quality_first {
        1000 * (1 << failures.saturating_sub(1).min(2))
    } else {
        3000
    }
}

fn rpc_controller(quality_first: bool) -> BaseController {
    let mut controller = BaseController::default();
    if quality_first {
        controller.timeout_ms = 1000;
    }
    controller
}

struct PeerCenterBase {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
    my_peer_id: PeerId,
    tasks: Mutex<JoinSet<()>>,
    lock: Arc<Mutex<()>>,
}

struct PeridicJobCtx<T> {
    my_peer_id: PeerId,
    center_peer: AtomicCell<PeerId>,
    job_ctx: T,
}

impl PeerCenterBase {
    pub async fn init(&self) -> Result<(), Error> {
        let Some(rpc_mgr) = self.peer_mgr.get_rpc_mgr().upgrade() else {
            return Err(Error::Shutdown);
        };
        rpc_mgr.rpc_server().registry().register(
            PeerCenterRpcServer::new(PeerCenterServer::new()),
            &self.peer_mgr.network_name(),
        );
        Ok(())
    }

    async fn select_center_peer(peer_mgr: &dyn PeerCenterPeerManagerTrait) -> Option<PeerId> {
        let peers = peer_mgr.list_routes().await;
        if peers.is_empty() {
            return None;
        }
        // find peer with alphabetical smallest id.
        let mut min_peer = peer_mgr.my_peer_id();
        for peer in peers.iter().filter(|route| {
            route.feature_flag.is_none_or(|flags| {
                !flags.is_public_server && flags.overlay_owner_peer_id.is_none()
            })
        }) {
            let peer_id = peer.peer_id;
            if peer_id < min_peer {
                min_peer = peer_id;
            }
        }
        Some(min_peer)
    }

    async fn init_periodic_job<
        T: Send + Sync + 'static + Clone,
        Fut: Future<Output = Result<u32, rpc_types::error::Error>> + Send + 'static,
    >(
        &self,
        job_ctx: T,
        job_fn: impl Fn(
            Box<dyn PeerCenterRpc<Controller = BaseController> + Send>,
            Arc<PeridicJobCtx<T>>,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    ) {
        let my_peer_id = self.my_peer_id;
        let peer_mgr = self.peer_mgr.clone();
        let lock = self.lock.clone();
        self.tasks.lock().await.spawn(
            async move {
                let ctx = Arc::new(PeridicJobCtx {
                    my_peer_id,
                    center_peer: AtomicCell::new(PeerId::default()),
                    job_ctx,
                });
                let quality_first = peer_mgr.quality_first();
                let mut failures = 0u32;
                let mut previous_center = None;
                loop {
                    let Some(center_peer) = Self::select_center_peer(&peer_mgr).await else {
                        tracing::trace!("no center peer found, sleep 1 second");
                        crate::foundation::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    };
                    let Some(rpc_mgr) = peer_mgr.get_rpc_mgr().upgrade() else {
                        tracing::error!("rpc manager is shutdown, exit periodic job");
                        return;
                    };

                    if previous_center != Some(center_peer) {
                        failures = 0;
                        previous_center = Some(center_peer);
                    }
                    ctx.center_peer.store(center_peer);
                    tracing::trace!(?center_peer, "run periodic job");
                    let operation = async {
                        let _g = lock.lock().await;
                        let stub = rpc_mgr
                            .rpc_client()
                            .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(
                                my_peer_id,
                                center_peer,
                                peer_mgr.network_name(),
                            );
                        job_fn(stub, ctx.clone()).await
                    };
                    let result = if quality_first {
                        watch_center(
                            center_peer,
                            || Self::select_center_peer(&peer_mgr),
                            operation,
                            Duration::from_millis(1500),
                        )
                        .await
                    } else {
                        CenterWait::Completed(operation.await)
                    };
                    let sleep_time_ms = match result {
                        CenterWait::Changed => continue,
                        CenterWait::Completed(Ok(delay)) => {
                            failures = 0;
                            delay
                        }
                        CenterWait::Completed(Err(error)) => {
                            tracing::error!(?center_peer, ?error, "periodic center job failed");
                            failures = failures.saturating_add(1);
                            retry_delay_ms(quality_first, failures)
                        }
                        CenterWait::TimedOut => {
                            tracing::warn!(
                                ?center_peer,
                                "periodic center job exceeded its deadline"
                            );
                            failures = failures.saturating_add(1);
                            retry_delay_ms(quality_first, failures)
                        }
                    };
                    let sleep =
                        crate::foundation::time::sleep(Duration::from_millis(sleep_time_ms as u64));
                    if quality_first {
                        let _ = watch_center(
                            center_peer,
                            || Self::select_center_peer(&peer_mgr),
                            sleep,
                            Duration::from_millis(sleep_time_ms as u64 + 1),
                        )
                        .await;
                    } else {
                        sleep.await;
                    }
                }
            }
            .instrument(tracing::info_span!("periodic_job", ?my_peer_id)),
        );
    }

    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        let my_peer_id = peer_mgr.my_peer_id();
        PeerCenterBase {
            peer_mgr,
            my_peer_id,
            tasks: Mutex::new(JoinSet::new()),
            lock: Arc::new(Mutex::new(())),
        }
    }

    async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[derive(Clone)]
pub struct PeerCenterInstanceService {
    global_peer_map: Arc<RwLock<GlobalPeerMap>>,
    global_peer_map_digest: Arc<AtomicCell<Digest>>,
}

#[async_trait::async_trait]
impl PeerCenterRpc for PeerCenterInstanceService {
    type Controller = BaseController;

    async fn get_global_peer_map(
        &self,
        _: BaseController,
        _: GetGlobalPeerMapRequest,
    ) -> Result<GetGlobalPeerMapResponse, rpc_types::error::Error> {
        let global_peer_map = self.global_peer_map.read().unwrap();
        Ok(GetGlobalPeerMapResponse {
            global_peer_map: global_peer_map.map.clone(),
            digest: Some(self.global_peer_map_digest.load()),
        })
    }

    async fn report_peers(
        &self,
        _: BaseController,
        _req: ReportPeersRequest,
    ) -> Result<ReportPeersResponse, rpc_types::error::Error> {
        Err(anyhow::anyhow!("not implemented").into())
    }
}

pub struct PeerCenterInstance {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,

    client: Arc<PeerCenterBase>,
    global_peer_map: Arc<RwLock<GlobalPeerMap>>,
    global_peer_map_digest: Arc<AtomicCell<Digest>>,
    global_peer_map_update_time: Arc<AtomicCell<Instant>>,
}

impl PeerCenterInstance {
    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        PeerCenterInstance {
            peer_mgr: peer_mgr.clone(),
            client: Arc::new(PeerCenterBase::new(peer_mgr.clone())),
            global_peer_map: Arc::new(RwLock::new(GlobalPeerMap::default())),
            global_peer_map_digest: Arc::new(AtomicCell::new(Digest::default())),
            global_peer_map_update_time: Arc::new(AtomicCell::new(Instant::now())),
        }
    }

    pub fn global_peer_map_snapshot(&self) -> GetGlobalPeerMapResponse {
        GetGlobalPeerMapResponse {
            global_peer_map: self.global_peer_map.read().unwrap().map.clone(),
            digest: Some(self.global_peer_map_digest.load()),
        }
    }

    pub async fn init(&self) {
        self.client.init().await.unwrap();
        self.init_get_global_info_job().await;
        self.init_report_peers_job().await;
    }

    pub async fn stop(&self) {
        self.client.stop().await;
    }

    async fn init_get_global_info_job(&self) {
        struct Ctx {
            global_peer_map: Arc<RwLock<GlobalPeerMap>>,
            global_peer_map_digest: Arc<AtomicCell<Digest>>,
            global_peer_map_update_time: Arc<AtomicCell<Instant>>,
            quality_first: bool,
        }

        let ctx = Arc::new(Ctx {
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_digest: self.global_peer_map_digest.clone(),
            global_peer_map_update_time: self.global_peer_map_update_time.clone(),
            quality_first: self.peer_mgr.quality_first(),
        });

        self.client
            .init_periodic_job(ctx, |client, ctx| async move {
                let poll_interval_ms = if ctx.job_ctx.quality_first {
                    1000
                } else {
                    15000
                };
                if ctx
                    .job_ctx
                    .global_peer_map_update_time
                    .load()
                    .elapsed()
                    .as_secs()
                    > 120
                {
                    ctx.job_ctx.global_peer_map_digest.store(Digest::default());
                }

                let ret = client
                    .get_global_peer_map(
                        rpc_controller(ctx.job_ctx.quality_first),
                        GetGlobalPeerMapRequest {
                            digest: ctx.job_ctx.global_peer_map_digest.load(),
                        },
                    )
                    .await;

                let Ok(resp) = ret else {
                    tracing::error!(
                        "get global info from center server got error result: {:?}",
                        ret
                    );
                    if ctx.job_ctx.quality_first {
                        return Err(ret.unwrap_err());
                    }
                    return Ok(10000);
                };

                if resp == GetGlobalPeerMapResponse::default() {
                    // digest match, no need to update
                    return Ok(poll_interval_ms);
                }

                tracing::info!(
                    "get global info from center server: {:?}, digest: {:?}",
                    resp.global_peer_map,
                    resp.digest
                );

                *ctx.job_ctx.global_peer_map.write().unwrap() = GlobalPeerMap {
                    map: resp.global_peer_map,
                };
                ctx.job_ctx
                    .global_peer_map_digest
                    .store(resp.digest.unwrap_or_default());
                ctx.job_ctx
                    .global_peer_map_update_time
                    .store(Instant::now());

                Ok(poll_interval_ms)
            })
            .await;
    }

    async fn init_report_peers_job(&self) {
        struct Ctx {
            peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
            last_report_peers: Mutex<BTreeSet<PeerId>>,

            last_center_peer: AtomicCell<PeerId>,
            last_report_time: AtomicCell<Instant>,
            quality_first: bool,
        }
        let ctx = Arc::new(Ctx {
            peer_mgr: self.peer_mgr.clone(),
            last_report_peers: Mutex::new(BTreeSet::new()),
            last_center_peer: AtomicCell::new(PeerId::default()),
            last_report_time: AtomicCell::new(Instant::now()),
            quality_first: self.peer_mgr.quality_first(),
        });

        self.client
            .init_periodic_job(ctx, |client, ctx| async move {
                let my_node_id = ctx.my_peer_id;
                let peers = ctx.job_ctx.peer_mgr.list_peers().await;
                let peer_list = peers.direct_peers.keys().copied().collect();
                let job_ctx = &ctx.job_ctx;
                let report_interval = if job_ctx.quality_first { 1 } else { 60 };
                let poll_interval_ms = if job_ctx.quality_first { 1000 } else { 5000 };

                // only report when:
                // 1. center peer changed
                // 2. the report interval has elapsed
                // 3. peers changed
                if ctx.center_peer.load() == ctx.job_ctx.last_center_peer.load()
                    && job_ctx.last_report_time.load().elapsed().as_secs() < report_interval
                    && *job_ctx.last_report_peers.lock().await == peer_list
                {
                    return Ok(poll_interval_ms);
                }

                let ret = client
                    .report_peers(
                        rpc_controller(ctx.job_ctx.quality_first),
                        ReportPeersRequest {
                            my_peer_id: my_node_id,
                            peer_infos: Some(peers),
                        },
                    )
                    .await;

                if let Err(error) = ret {
                    tracing::error!(?error, "failed to report peers to center");
                    if job_ctx.quality_first {
                        return Err(error);
                    }
                } else {
                    ctx.job_ctx.last_center_peer.store(ctx.center_peer.load());
                    *ctx.job_ctx.last_report_peers.lock().await = peer_list;
                    ctx.job_ctx.last_report_time.store(Instant::now());
                }

                Ok(poll_interval_ms)
            })
            .await;
    }

    pub fn get_rpc_service(&self) -> PeerCenterInstanceService {
        PeerCenterInstanceService {
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_digest: self.global_peer_map_digest.clone(),
        }
    }

    pub fn get_cost_calculator(&self) -> RouteCostCalculator {
        struct RouteCostCalculatorImpl {
            quality_first: bool,
            observed: HashMap<(PeerId, PeerId), (u64, Instant)>,
            last_quality_update: Instant,
            global_peer_map: Arc<RwLock<GlobalPeerMap>>,

            global_peer_map_clone: GlobalPeerMap,

            last_update_time: AtomicCell<Instant>,
            global_peer_map_update_time: Arc<AtomicCell<Instant>>,
        }

        impl RouteCostCalculatorImpl {
            fn directed_cost(&self, src: PeerId, dst: PeerId) -> Option<i32> {
                self.global_peer_map_clone
                    .map
                    .get(&src)
                    .and_then(|src_peer_info| src_peer_info.direct_peers.get(&dst))
                    .map(|info| {
                        if self.quality_first {
                            match info.route_cost {
                                Some(cost)
                                    if self.observed.get(&(src, dst)).is_some_and(|(_, at)| {
                                        at.elapsed() <= Duration::from_secs(6)
                                    }) =>
                                {
                                    cost.max(1)
                                }
                                Some(_) => crate::peers::conn::link_quality::UNKNOWN_COST,
                                None => info.latency_ms,
                            }
                        } else {
                            info.latency_ms
                        }
                    })
            }
        }

        impl RouteCostCalculatorInterface for RouteCostCalculatorImpl {
            fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
                if let Some(cost) = self.directed_cost(src, dst) {
                    return cost;
                }
                self.directed_cost(dst, src).unwrap_or(500)
            }

            fn begin_update(&mut self) {
                let global_peer_map = self.global_peer_map.read().unwrap();
                self.global_peer_map_clone = global_peer_map.clone();
                if self.quality_first {
                    let mut current = HashMap::new();
                    for (src, peer) in &global_peer_map.map {
                        for (dst, info) in &peer.direct_peers {
                            if let Some(sequence) = info.quality_sequence {
                                let previous = self.observed.get(&(*src, *dst)).copied();
                                let at = match previous {
                                    Some((old, at)) if old == sequence => at,
                                    _ => Instant::now(),
                                };
                                current.insert((*src, *dst), (sequence, at));
                            }
                        }
                    }
                    self.observed = current;
                    self.last_quality_update = Instant::now();
                }
            }

            fn end_update(&mut self) {
                self.last_update_time
                    .store(self.global_peer_map_update_time.load());
            }

            fn need_update(&self) -> bool {
                self.last_update_time.load() < self.global_peer_map_update_time.load()
                    || (self.quality_first
                        && self.last_quality_update.elapsed() >= Duration::from_secs(1))
            }
        }

        Box::new(RouteCostCalculatorImpl {
            quality_first: self.peer_mgr.quality_first(),
            observed: HashMap::new(),
            last_quality_update: Instant::now(),
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_clone: GlobalPeerMap::default(),
            last_update_time: AtomicCell::new(
                self.global_peer_map_update_time.load() - Duration::from_secs(1),
            ),
            global_peer_map_update_time: self.global_peer_map_update_time.clone(),
        })
    }
}

#[cfg(test)]
mod scheduling_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test(start_paused = true)]
    async fn failed_center_is_bounded_and_center_change_interrupts_backoff() {
        let center = Arc::new(AtomicU32::new(1));
        let result = watch_center(
            1,
            || std::future::ready(Some(center.load(Ordering::Relaxed))),
            std::future::pending::<()>(),
            Duration::from_millis(1500),
        )
        .await;
        assert!(matches!(result, CenterWait::TimedOut));
        let began = tokio::time::Instant::now();
        let changed = center.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            changed.store(2, Ordering::Relaxed);
        });
        let result = watch_center(
            1,
            || std::future::ready(Some(center.load(Ordering::Relaxed))),
            crate::foundation::time::sleep(Duration::from_millis(retry_delay_ms(true, 8) as u64)),
            Duration::from_secs(5),
        )
        .await;
        assert!(matches!(result, CenterWait::Changed));
        assert!(began.elapsed() <= Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn successful_job_completes_and_consecutive_failures_have_bounded_backoff() {
        assert!(matches!(
            watch_center(
                1,
                || std::future::ready(Some(1)),
                async { 17 },
                Duration::from_secs(1)
            )
            .await,
            CenterWait::Completed(17)
        ));
        let start = tokio::time::Instant::now();
        for failures in 1..=5 {
            crate::foundation::time::sleep(Duration::from_millis(
                retry_delay_ms(true, failures) as u64
            ))
            .await;
        }
        assert_eq!(start.elapsed(), Duration::from_secs(15));
        assert_eq!(rpc_controller(true).timeout_ms, 1000);
        assert_eq!(
            rpc_controller(false).timeout_ms,
            BaseController::default().timeout_ms
        );
        assert_eq!(retry_delay_ms(false, 20), 3000);
    }
}

#[cfg(test)]
mod quality_cost_tests {
    use super::*;
    use crate::proto::peer_rpc::DirectConnectedPeerInfo;

    struct Manager(bool);
    #[async_trait::async_trait]
    impl PeerCenterPeerManagerTrait for Manager {
        fn quality_first(&self) -> bool {
            self.0
        }
        async fn list_peers(&self) -> PeerInfoForGlobalMap {
            Default::default()
        }
        fn my_peer_id(&self) -> PeerId {
            1
        }
        fn network_name(&self) -> String {
            "test".into()
        }
        fn get_rpc_mgr(&self) -> Weak<PeerRpcManager> {
            Weak::new()
        }
        async fn list_routes(&self) -> Vec<CoreRoute> {
            vec![]
        }
    }

    #[tokio::test]
    async fn quality_cost_preserves_rtt_falls_back_for_old_nodes_and_expires() {
        let instance = PeerCenterInstance::new(Arc::new(Manager(true)));
        instance.global_peer_map.write().unwrap().map.insert(
            1,
            PeerInfoForGlobalMap {
                direct_peers: [
                    (
                        2,
                        DirectConnectedPeerInfo {
                            latency_ms: 1,
                            route_cost: Some(700),
                            quality_sequence: Some(20),
                        },
                    ),
                    (
                        3,
                        DirectConnectedPeerInfo {
                            latency_ms: 50,
                            route_cost: None,
                            quality_sequence: None,
                        },
                    ),
                ]
                .into(),
            },
        );
        let mut calculator = instance.get_cost_calculator();
        calculator.begin_update();
        assert_eq!(calculator.calculate_cost(1, 2), 700);
        assert_eq!(calculator.calculate_cost(1, 3), 50);
        assert_eq!(
            instance.global_peer_map.read().unwrap().map[&1].direct_peers[&2].latency_ms,
            1
        );
        crate::foundation::time::sleep(Duration::from_millis(6100)).await;
        assert!(calculator.need_update());
        calculator.begin_update();
        assert_eq!(
            calculator.calculate_cost(1, 2),
            crate::peers::conn::link_quality::UNKNOWN_COST
        );
        instance
            .global_peer_map
            .write()
            .unwrap()
            .map
            .get_mut(&1)
            .unwrap()
            .direct_peers
            .get_mut(&2)
            .unwrap()
            .quality_sequence = Some(21);
        calculator.begin_update();
        assert_eq!(calculator.calculate_cost(1, 2), 700);

        let legacy = PeerCenterInstance::new(Arc::new(Manager(false)));
        *legacy.global_peer_map.write().unwrap() = instance.global_peer_map.read().unwrap().clone();
        let mut calculator = legacy.get_cost_calculator();
        calculator.begin_update();
        assert_eq!(calculator.calculate_cost(1, 2), 1);
    }
}
