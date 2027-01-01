use super::*;
use serde_json::json;
use std::future::Future;

#[derive(Default)]
struct State {
    snapshot: Value,
    changes: Vec<(bool, usize)>,
    fail_rule_add: bool,
    fail_delete: bool,
    delete_failures: usize,
    snapshots: usize,
    delay: Duration,
    gate: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
}
struct MemoryKernel(Arc<Mutex<State>>);
impl Kernel for MemoryKernel {
    fn snapshot(&self, _: &SocketContext) -> anyhow::Result<Value> {
        let (delay, gate) = {
            let mut s = self.0.lock().unwrap();
            s.snapshots += 1;
            (
                s.delay,
                if s.changes.len() >= 2 {
                    s.gate.clone()
                } else {
                    None
                },
            )
        };
        if let Some(gate) = gate {
            let (lock, wake) = &*gate;
            let ready = lock.lock().unwrap();
            let _ready = wake.wait_while(ready, |ready| !*ready).unwrap();
        }
        std::thread::sleep(delay);
        Ok(self.0.lock().unwrap().snapshot.clone())
    }
    fn change(&self, _: &SocketContext, p: &Plan, kind: Kind, add: bool) -> anyhow::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.changes.push((add, kind as usize));
        ensure!(
            !(add && matches!(kind, Kind::Rule) && s.fail_rule_add),
            "injected rule add failure"
        );
        ensure!(add || !s.fail_delete, "injected cleanup failure");
        if !add && s.delete_failures > 0 {
            s.delete_failures -= 1;
            anyhow::bail!("injected transient cleanup failure");
        }
        let values = s.snapshot[kind.field()].as_array_mut().unwrap();
        if add {
            values.push(match kind {
                Kind::Route => json!({"dst": p.target.to_string(), "gateway": p.selection.gateway.to_string(), "dev": p.selection.device, "prefsrc": p.selection.source.to_string(), "table": p.mark, "protocol": 242, "metric": p.mark, "flags": ["onlink"]}),
                Kind::Rule => json!({"priority": p.priority, "src": "all", "dst": format!("{}/32", p.target), "fwmark": format!("0x{:x}", p.mark), "table": p.mark, "protocol": 242}),
            });
        } else {
            // Kernel delete selectors do not compare every JSON/output attribute.
            values.retain(|v| match kind {
                Kind::Route => {
                    !(policy::host_route(v, p.target)
                        && policy::route_table(v) == Some(p.mark)
                        && v["protocol"] == 242)
                }
                Kind::Rule => {
                    !(v["priority"] == p.priority && v["table"] == p.mark && v["protocol"] == 242)
                }
            });
        }
        Ok(())
    }
}
fn fixture() -> (Coordinator, Arc<Mutex<State>>) {
    let state = Arc::new(Mutex::new(State {
        snapshot: super::super::policy::tests::fixture(),
        ..State::default()
    }));
    (
        Coordinator::start(MemoryKernel(state.clone())).unwrap(),
        state,
    )
}
async fn lease(c: &Coordinator) -> GatewayRoute {
    c.acquire("192.168.50.9".parse().unwrap(), SocketContext::default())
        .await
        .unwrap()
        .expect("eligible native lease was not acquired")
}
async fn eventually(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while !condition() {
        assert!(Instant::now() < deadline, "condition timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
#[tokio::test]
async fn shutdown_drains_held_leases_and_invalidates_them() {
    let (c, state) = fixture();
    let a = lease(&c).await;
    let b = lease(&c).await;

    c.shutdown().await.unwrap();

    assert!(a.invalidated().is_cancelled());
    assert!(b.invalidated().is_cancelled());
    assert_eq!(
        state.lock().unwrap().snapshot,
        super::super::policy::tests::fixture(),
        "shutdown returned before held leases were cleaned"
    );
    let changes = state.lock().unwrap().changes.clone();
    drop((a, b));
    c.shutdown().await.unwrap();
    assert_eq!(state.lock().unwrap().changes, changes);
}

#[tokio::test]
async fn shutdown_preserves_external_replacements_and_unmarked_routes() {
    for field in ["routes", "rules"] {
        let (c, state) = fixture();
        let route = lease(&c).await;
        let replacement = {
            let mut s = state.lock().unwrap();
            let v = s.snapshot[field]
                .as_array_mut()
                .unwrap()
                .last_mut()
                .unwrap();
            if field == "routes" {
                v["scope"] = json!("global");
            } else {
                v["action"] = json!("to_tbl");
            }
            v.clone()
        };
        let mut expected = super::super::policy::tests::fixture();
        expected[field].as_array_mut().unwrap().push(replacement);

        c.shutdown().await.unwrap();

        assert!(route.invalidated().is_cancelled());
        assert_eq!(
            state.lock().unwrap().snapshot,
            expected,
            "shutdown deleted external replacement or changed ordinary routing"
        );
    }
}

#[tokio::test]
async fn shutdown_retries_cleanup_before_reporting_success() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    state.lock().unwrap().delete_failures = 2;

    c.shutdown().await.unwrap();

    assert!(route.invalidated().is_cancelled());
    let s = state.lock().unwrap();
    assert_eq!(s.delete_failures, 0);
    assert_eq!(s.snapshot, super::super::policy::tests::fixture());
    assert_eq!(s.changes.iter().filter(|(add, _)| !add).count(), 4);
}

#[tokio::test]
async fn shutdown_cleanup_deadline_returns_and_caches_error() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    state.lock().unwrap().fail_delete = true;

    let result = c.shutdown_with_timeout(Duration::from_millis(120)).await;

    assert!(result.is_err(), "unclean shutdown reported success");
    assert!(route.invalidated().is_cancelled());
    eventually(|| c.completion.get().is_some()).await;
    let changes = {
        let mut s = state.lock().unwrap();
        assert_ne!(s.snapshot, super::super::policy::tests::fixture());
        assert!(s.changes.iter().filter(|(add, _)| !add).count() >= 2);
        s.fail_delete = false;
        s.changes.clone()
    };
    assert!(c.shutdown().await.is_err(), "lost failed drain completion");
    assert_eq!(state.lock().unwrap().changes, changes);
}

#[tokio::test]
async fn shutdown_rejects_acquisition_and_shares_concurrent_completion() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    let (first, second) = tokio::join!(c.shutdown(), c.shutdown());
    first.unwrap();
    second.unwrap();
    assert!(route.invalidated().is_cancelled());
    let changes = state.lock().unwrap().changes.clone();

    assert!(
        c.acquire("192.168.50.9".parse().unwrap(), SocketContext::default())
            .await
            .is_err(),
        "shutdown accepted a new native acquisition"
    );
    c.shutdown().await.unwrap();
    assert_eq!(state.lock().unwrap().changes, changes);
    assert_eq!(
        state.lock().unwrap().snapshot,
        super::super::policy::tests::fixture()
    );
}

#[tokio::test]
async fn shutdown_empty_worker_never_queries_or_mutates_kernel() {
    let (c, state) = fixture();
    c.shutdown().await.unwrap();
    c.shutdown().await.unwrap();
    let s = state.lock().unwrap();
    assert_eq!(s.snapshots, 0);
    assert!(s.changes.is_empty());
    assert_eq!(s.snapshot, super::super::policy::tests::fixture());
}

#[tokio::test]
async fn shutdown_disabled_does_not_initialize_coordinator() {
    // Local registry exercises the exact production no-init path without sealing
    // the process-wide registry used by independently selected netns tests.
    let coordinator = OnceLock::new();
    let stopping = Mutex::new(false);
    shutdown_existing(&coordinator, &stopping).await.unwrap();
    shutdown_existing(&coordinator, &stopping).await.unwrap();
    assert!(
        coordinator.get().is_none(),
        "disabled shutdown initialized native worker"
    );
    assert!(*stopping.lock().unwrap());
}

#[tokio::test]
async fn shutdown_stopped_worker_without_completion_is_an_error() {
    struct StoppedKernel;
    impl Kernel for StoppedKernel {
        fn enter_worker(&self) -> anyhow::Result<()> {
            anyhow::bail!("injected worker startup failure")
        }
        fn snapshot(&self, _: &SocketContext) -> anyhow::Result<Value> {
            panic!("stopped worker queried kernel")
        }
        fn change(&self, _: &SocketContext, _: &Plan, _: Kind, _: bool) -> anyhow::Result<()> {
            panic!("stopped worker mutated kernel")
        }
    }
    let c = Coordinator::start(StoppedKernel).unwrap();
    assert!(
        c.shutdown().await.is_err(),
        "stopped worker claimed a completed drain"
    );
    assert!(c.shutdown().await.is_err());
    assert!(c.completion.get().is_none());
}

#[tokio::test]
async fn shutdown_deadline_does_not_block_runtime_on_stalled_worker() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    state.lock().unwrap().gate = Some(gate.clone());
    let start = Instant::now();
    let result = c.shutdown_with_timeout(Duration::from_millis(100)).await;
    // Always release the fake kernel before assertions, including under mutants.
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();

    assert!(result.is_err(), "stalled worker reported a completed drain");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "shutdown blocked the Tokio runtime"
    );
    eventually(|| c.completion.get().is_some()).await;
    c.shutdown().await.unwrap();
    assert!(route.invalidated().is_cancelled());
    assert_eq!(
        state.lock().unwrap().snapshot,
        super::super::policy::tests::fixture()
    );
}

#[tokio::test]
async fn shutdown_rejects_acquisition_while_drain_is_pending() {
    let (c, state) = fixture();
    let c = Arc::new(c);
    let route = lease(&c).await;
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let before = {
        let mut s = state.lock().unwrap();
        s.gate = Some(gate.clone());
        s.snapshots
    };
    let task = {
        let c = c.clone();
        tokio::spawn(async move { c.shutdown().await })
    };
    eventually(|| state.lock().unwrap().snapshots > before).await;
    let acquisition = tokio::time::timeout(
        Duration::from_millis(100),
        c.acquire("192.168.50.9".parse().unwrap(), SocketContext::default()),
    )
    .await;
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    task.await.unwrap().unwrap();

    assert!(
        matches!(acquisition, Ok(Err(_))),
        "native acquisition was not rejected immediately during drain"
    );
    assert!(route.invalidated().is_cancelled());
    assert_eq!(state.lock().unwrap().changes.len(), 4);
}

#[tokio::test]
async fn shutdown_rejects_queued_acquisition_without_installing_it() {
    let (c, state) = fixture();
    let c = Arc::new(c);
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    state.lock().unwrap().gate = Some(gate.clone());
    let first = {
        let c = c.clone();
        tokio::spawn(async move { lease(&c).await })
    };
    eventually(|| state.lock().unwrap().changes.len() == 2).await;
    // Poll the real acquire future once: it queues behind the stalled install.
    let queued = c.acquire("192.168.50.9".parse().unwrap(), SocketContext::default());
    tokio::pin!(queued);
    assert!(
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(queued.as_mut().poll(cx).is_pending())
        })
        .await
    );
    let shutdown = {
        let c = c.clone();
        tokio::spawn(async move { c.shutdown().await })
    };
    eventually(|| !*c.accepting.lock().unwrap()).await;
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    let route = first.await.unwrap();
    let result = queued.await;
    shutdown.await.unwrap().unwrap();

    assert!(
        result.is_err(),
        "shutdown installed an already queued acquisition"
    );
    assert!(route.invalidated().is_cancelled());
    assert_eq!(state.lock().unwrap().changes.len(), 4);
    assert_eq!(
        state.lock().unwrap().snapshot,
        super::super::policy::tests::fixture()
    );
}

#[tokio::test]
async fn acquisition_returns_a_socket_scoped_lease() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    assert_eq!(route.source(), "192.168.50.2".parse::<Ipv4Addr>().unwrap());
    assert!(route.context().socket_mark.unwrap() >= 0x40000000);
    assert_eq!(
        state.lock().unwrap().snapshot["routes"][0],
        super::super::policy::tests::fixture()["routes"][0]
    );
    assert!(!route.invalidated().is_cancelled());
}

#[tokio::test]
async fn unique_leases_do_not_borrow_or_release_each_other() {
    let (c, state) = fixture();
    let a = lease(&c).await;
    let b = lease(&c).await;
    assert_ne!(a.context().socket_mark, b.context().socket_mark);
    assert_eq!(
        state.lock().unwrap().snapshot["rules"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    drop(a);
    eventually(|| {
        state.lock().unwrap().snapshot["rules"]
            .as_array()
            .unwrap()
            .len()
            == 4
    })
    .await;
    assert!(!b.invalidated().is_cancelled());
    drop(b);
    eventually(|| state.lock().unwrap().snapshot == super::super::policy::tests::fixture()).await;
}

#[tokio::test]
async fn failed_rule_add_rolls_back_only_the_successful_route_add() {
    let (c, state) = fixture();
    state.lock().unwrap().fail_rule_add = true;
    assert!(
        c.acquire("192.168.50.9".parse().unwrap(), SocketContext::default())
            .await
            .is_err()
    );
    assert_eq!(
        state.lock().unwrap().snapshot,
        super::super::policy::tests::fixture()
    );
    assert_eq!(
        state.lock().unwrap().changes,
        vec![(true, 0), (true, 1), (false, 0)]
    );
}

#[tokio::test]
async fn cancellation_during_install_delivers_no_orphan_lease() {
    let (c, state) = fixture();
    let c = Arc::new(c);
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    state.lock().unwrap().gate = Some(gate.clone());
    let task = {
        let c = c.clone();
        tokio::spawn(async move {
            c.acquire("192.168.50.9".parse().unwrap(), SocketContext::default())
                .await
        })
    };
    eventually(|| state.lock().unwrap().changes.len() == 2).await;
    task.abort();
    let _ = task.await;
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    eventually(|| state.lock().unwrap().snapshot == super::super::policy::tests::fixture()).await;
}

#[tokio::test]
async fn cleanup_failure_is_retried_without_touching_main_routes() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    state.lock().unwrap().fail_delete = true;
    drop(route);
    eventually(|| state.lock().unwrap().changes.iter().any(|(add, _)| !add)).await;
    assert_eq!(
        state.lock().unwrap().snapshot["routes"][0],
        super::super::policy::tests::fixture()["routes"][0]
    );
    state.lock().unwrap().fail_delete = false;
    eventually(|| state.lock().unwrap().snapshot == super::super::policy::tests::fixture()).await;
}

#[tokio::test]
async fn external_replacement_objects_are_retained() {
    for field in ["routes", "rules"] {
        let (c, state) = fixture();
        let route = lease(&c).await;
        let replacement = {
            let mut s = state.lock().unwrap();
            let v = s.snapshot[field]
                .as_array_mut()
                .unwrap()
                .last_mut()
                .unwrap();
            if field == "routes" {
                v["mtu"] = json!(1300);
            } else {
                v["suppress_prefixlength"] = json!(0);
            }
            v.clone()
        };
        let invalidated = route.invalidated();
        drop(route);
        eventually(|| invalidated.is_cancelled()).await;
        eventually(|| state.lock().unwrap().changes.len() >= 3).await;
        assert!(
            state.lock().unwrap().snapshot[field]
                .as_array()
                .unwrap()
                .contains(&replacement)
        );
    }
}

#[tokio::test]
async fn policy_or_interface_change_invalidates_then_cleans() {
    for field in ["interface", "policy", "main", "source"] {
        let (c, state) = fixture();
        let route = lease(&c).await;
        {
            let mut s = state.lock().unwrap();
            match field {
                "interface" => s.snapshot["links"][0]["address"] = json!("02:00:00:00:00:08"),
                "policy" => s.snapshot["rules"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"priority": 99, "table": 100, "src": "all"})),
                "main" => s.snapshot["routes"][0]["gateway"] = json!("192.168.50.3"),
                _ => s.snapshot["addresses"][0]["addr_info"][0]["prefixlen"] = json!(25),
            }
        }
        tokio::time::timeout(Duration::from_secs(2), route.invalidated().cancelled())
            .await
            .unwrap();
        eventually(|| {
            state.lock().unwrap().snapshot["routes"]
                .as_array()
                .unwrap()
                .len()
                == 2
        })
        .await;
    }
}

#[tokio::test]
async fn watchdog_invalidates_within_two_seconds_even_when_worker_stalls() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    state.lock().unwrap().delay = Duration::from_secs(3);
    tokio::time::timeout(Duration::from_secs(2), route.invalidated().cancelled())
        .await
        .expect("watchdog did not close stale lease");
    state.lock().unwrap().delay = Duration::ZERO;
}

#[tokio::test]
async fn namespace_replacement_cancels_without_mutating_the_new_namespace() {
    let (c, state) = fixture();
    let route = lease(&c).await;
    state.lock().unwrap().snapshot["namespace"] = json!([1, 43]);
    tokio::time::timeout(Duration::from_secs(2), route.invalidated().cancelled())
        .await
        .unwrap();
    assert_eq!(
        state.lock().unwrap().changes.len(),
        2,
        "cleanup crossed namespace identity"
    );
    state.lock().unwrap().snapshot["namespace"] = json!([1, 42]);
    eventually(|| state.lock().unwrap().snapshot == super::super::policy::tests::fixture()).await;
}

#[tokio::test]
async fn nonzero_marks_ipv6_and_bad_namespaces_never_mutate() {
    let (c, state) = fixture();
    let mut contexts = vec![SocketContext::default(); 3];
    contexts[0].socket_mark = Some(12);
    contexts[1].ip_version = IpVersion::V6;
    contexts[2].netns = Some(easytier_core::socket::NetNamespace::new("../other"));
    for context in contexts {
        assert!(
            c.acquire("192.168.50.9".parse().unwrap(), context)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(state.lock().unwrap().changes.is_empty());
}
