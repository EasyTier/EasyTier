use super::{
    ip::{IpKernel, Kernel, Kind, Plan},
    policy,
};
use anyhow::{Context, ensure};
use easytier_core::{
    connectivity::gateway_fallback::GatewayRoute,
    socket::{IpVersion, SocketContext},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

type Reply = oneshot::Sender<anyhow::Result<Option<GatewayRoute>>>;
type ShutdownResult = Result<(), String>;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
enum Message {
    Acquire(Ipv4Addr, SocketContext, Reply),
    Release(u64),
    Drain(Instant, oneshot::Sender<ShutdownResult>),
}
struct Guard {
    id: u64,
    sender: Arc<mpsc::Sender<Message>>,
}
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.sender.send(Message::Release(self.id));
    }
}
struct Coordinator {
    sender: Arc<mpsc::Sender<Message>>,
    accepting: Arc<Mutex<bool>>,
    completion: Arc<OnceLock<ShutdownResult>>,
}
static COORDINATOR: OnceLock<Result<Coordinator, String>> = OnceLock::new();
// Also seal the uninitialized case, and serialize initialization against shutdown.
static STOPPING: Mutex<bool> = Mutex::new(false);

pub(super) async fn acquire(
    target: Ipv4Addr,
    context: SocketContext,
) -> anyhow::Result<Option<GatewayRoute>> {
    if !eligible(&context) || !target.is_private() {
        return Ok(None);
    }
    let coordinator = {
        let stopping = STOPPING.lock().unwrap();
        ensure!(!*stopping, "gateway lease worker shutting down");
        COORDINATOR.get_or_init(|| {
            IpKernel::new()
                .and_then(Coordinator::start)
                .map_err(|e| e.to_string())
        })
    };
    match coordinator {
        Ok(c) => c.acquire(target, context).await,
        Err(e) => Err(anyhow::anyhow!(e.clone())),
    }
}
pub(super) async fn shutdown() -> anyhow::Result<()> {
    shutdown_existing(&COORDINATOR, &STOPPING).await
}
async fn shutdown_existing(
    coordinator: &OnceLock<Result<Coordinator, String>>,
    stopping: &Mutex<bool>,
) -> anyhow::Result<()> {
    let existing = {
        let mut stopping = stopping.lock().unwrap();
        *stopping = true;
        coordinator.get()
    };
    match existing {
        None => Ok(()),
        Some(Ok(c)) => c.shutdown().await,
        Some(Err(e)) => Err(anyhow::anyhow!(e.clone())),
    }
}
fn eligible(context: &SocketContext) -> bool {
    context.socket_mark.unwrap_or(0) == 0
        && context.ip_version != IpVersion::V6
        && context.netns.as_ref().is_none_or(|n| {
            let s = n.token();
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
}

type Deadlines = Arc<Mutex<BTreeMap<u64, (Instant, CancellationToken)>>>;
struct Watch {
    deadlines: Deadlines,
    stop: Arc<AtomicBool>,
}
impl Watch {
    fn new() -> anyhow::Result<Self> {
        let deadlines: Deadlines = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (d, s) = (deadlines.clone(), stop.clone());
        std::thread::Builder::new()
            .name("gateway-lease-watch".into())
            .spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(50));
                    for (last, token) in d.lock().unwrap().values() {
                        if last.elapsed() >= Duration::from_millis(1500) {
                            token.cancel();
                        }
                    }
                }
            })?;
        Ok(Self { deadlines, stop })
    }
    fn refresh(&self, id: u64, token: &CancellationToken) {
        self.deadlines
            .lock()
            .unwrap()
            .insert(id, (Instant::now(), token.clone()));
    }
    fn remove(&self, id: u64) {
        self.deadlines.lock().unwrap().remove(&id);
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for (_, t) in self.deadlines.lock().unwrap().values() {
            t.cancel();
        }
    }
}

struct Entry {
    context: SocketContext,
    plan: Plan,
    token: CancellationToken,
    installed: [bool; 2],
    records: [Option<Value>; 2],
}
impl Entry {
    fn intact(&self, snapshot: &Value) -> bool {
        snapshot["namespace"] == self.plan.namespace
            && [Kind::Route, Kind::Rule].into_iter().all(|k| {
                self.installed[k as usize]
                    && self.records[k as usize].as_ref().is_some_and(|r| {
                        snapshot[k.field()]
                            .as_array()
                            .is_some_and(|a| a.iter().filter(|v| *v == r).count() == 1)
                    })
            })
    }
    fn cleanup<K: Kernel>(&mut self, kernel: &K, snapshot: &Value) {
        if snapshot["namespace"] != self.plan.namespace {
            return;
        }
        for kind in [Kind::Rule, Kind::Route] {
            let i = kind as usize;
            if !self.installed[i] {
                continue;
            }
            let Some(values) = snapshot[kind.field()].as_array() else {
                return;
            };
            // On partial success, capture only the complete object matching the installation plan.
            let matches: Vec<_> = values
                .iter()
                .filter(|v| self.plan.matches(kind, v))
                .collect();
            if matches.len() != 1 || self.records[i].as_ref().is_some_and(|r| r != matches[0]) {
                self.installed[i] = false;
                continue;
            }
            self.records[i] = Some(matches[0].clone());
            if kernel
                .change(&self.context, &self.plan, kind, false)
                .is_err()
            {
                return;
            }
            self.installed[i] = false;
        }
    }
}
fn view(
    snapshot: &Value,
    entries: &BTreeMap<u64, Entry>,
    context: &SocketContext,
    extra: Option<&Entry>,
) -> Value {
    let mut result = snapshot.clone();
    for kind in [Kind::Route, Kind::Rule] {
        if let Some(values) = result[kind.field()].as_array_mut() {
            values.retain(|v| {
                !entries.values().chain(extra).any(|e| {
                    e.context.netns == context.netns
                        && e.plan.namespace == snapshot["namespace"]
                        && e.installed[kind as usize]
                        && e.records[kind as usize].as_ref() == Some(v)
                })
            });
        }
    }
    result
}
impl Coordinator {
    fn start<K: Kernel>(kernel: K) -> anyhow::Result<Self> {
        let (send, receive) = mpsc::channel();
        let sender = Arc::new(send);
        let weak = Arc::downgrade(&sender);
        let watch = Watch::new()?;
        let accepting = Arc::new(Mutex::new(true));
        let completion = Arc::new(OnceLock::new());
        let (worker_accepting, worker_completion) = (accepting.clone(), completion.clone());
        // A worker must start in the process's base namespace, not the calling Tokio thread's temporary one.
        std::thread::Builder::new()
            .name("gateway-route-leases".into())
            .spawn(move || {
                if kernel.enter_worker().is_err() {
                    return;
                }
                let mut entries = BTreeMap::<u64, Entry>::new();
                let (mut next_id, mut tick) = (0_u64, Instant::now());
                loop {
                    if tick.elapsed() >= Duration::from_millis(500) {
                        maintain(&kernel, &mut entries, &watch);
                        tick = Instant::now();
                    }
                    match receive.recv_timeout(Duration::from_millis(50)) {
                        Ok(Message::Release(id)) => {
                            if let Some(e) = entries.get_mut(&id) {
                                e.token.cancel();
                            }
                            maintain(&kernel, &mut entries, &watch);
                        }
                        Ok(Message::Acquire(target, context, reply)) => {
                            if reply.is_closed() {
                                continue;
                            }
                            if !*worker_accepting.lock().unwrap() {
                                let _ = reply.send(Err(anyhow::anyhow!(
                                    "gateway lease worker shutting down"
                                )));
                                continue;
                            }
                            next_id += 1;
                            let result = install(
                                &kernel,
                                &mut entries,
                                &watch,
                                &weak,
                                next_id,
                                target,
                                context,
                            );
                            // Failed delivery drops GatewayRoute, whose guard queues a serialized release.
                            let _ = reply.send(result);
                        }
                        Ok(Message::Drain(until, reply)) => {
                            let result = drain(&kernel, &mut entries, &watch, until);
                            // Publish before stopping: concurrent waiters whose queued
                            // replies are dropped can still observe the same completion.
                            let _ = worker_completion.set(result.clone());
                            let _ = reply.send(result);
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => (),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Self {
            sender,
            accepting,
            completion,
        })
    }
    async fn acquire(
        &self,
        target: Ipv4Addr,
        context: SocketContext,
    ) -> anyhow::Result<Option<GatewayRoute>> {
        if !eligible(&context) || !target.is_private() {
            return Ok(None);
        }
        let (send, receive) = oneshot::channel();
        {
            let accepting = self.accepting.lock().unwrap();
            ensure!(*accepting, "gateway lease worker shutting down");
            self.sender
                .send(Message::Acquire(target, context, send))
                .map_err(|_| anyhow::anyhow!("gateway lease worker stopped"))?;
        }
        receive.await.context("gateway lease worker stopped")?
    }
    async fn shutdown(&self) -> anyhow::Result<()> {
        self.shutdown_with_timeout(SHUTDOWN_TIMEOUT).await
    }
    async fn shutdown_with_timeout(&self, timeout: Duration) -> anyhow::Result<()> {
        let until = Instant::now() + timeout;
        let (send, receive) = oneshot::channel();
        {
            // Queue under the same lock as Acquire: no acquisition can follow Drain.
            let mut accepting = self.accepting.lock().unwrap();
            *accepting = false;
            if let Some(result) = self.completion.get() {
                return result.clone().map_err(anyhow::Error::msg);
            }
            if self.sender.send(Message::Drain(until, send)).is_err() {
                return self.completed_or_error("gateway lease worker stopped before drain");
            }
        }
        match tokio::time::timeout_at(tokio::time::Instant::from_std(until), receive).await {
            Ok(Ok(result)) => result.map_err(anyhow::Error::msg),
            Ok(Err(_)) => self.completed_or_error("gateway lease worker stopped before drain"),
            Err(_) => self.completed_or_error("gateway lease shutdown deadline exceeded"),
        }
    }
    fn completed_or_error(&self, error: &str) -> anyhow::Result<()> {
        self.completion
            .get()
            .cloned()
            .unwrap_or_else(|| Err(error.to_owned()))
            .map_err(anyhow::Error::msg)
    }
}
fn drain<K: Kernel>(
    kernel: &K,
    entries: &mut BTreeMap<u64, Entry>,
    watch: &Watch,
    until: Instant,
) -> ShutdownResult {
    // Held GatewayRoutes must become unusable before their private policy is removed.
    for entry in entries.values() {
        entry.token.cancel();
    }
    while !entries.is_empty() {
        if Instant::now() >= until {
            return Err(format!(
                "gateway lease shutdown deadline exceeded with {} owned entries remaining",
                entries.len()
            ));
        }
        // Reuse the existing full-record ownership check and precise delete selectors.
        maintain(kernel, entries, watch);
        if !entries.is_empty() {
            std::thread::sleep(
                Duration::from_millis(25).min(until.saturating_duration_since(Instant::now())),
            );
        }
    }
    Ok(())
}
fn install<K: Kernel>(
    kernel: &K,
    entries: &mut BTreeMap<u64, Entry>,
    watch: &Watch,
    sender: &Weak<mpsc::Sender<Message>>,
    id: u64,
    target: Ipv4Addr,
    mut context: SocketContext,
) -> anyhow::Result<Option<GatewayRoute>> {
    let before = kernel.snapshot(&context)?;
    let Some(selection) = policy::select(target, &view(&before, entries, &context, None)) else {
        return Ok(None);
    };
    let (mark, priority) = (0..64)
        .find_map(|_| {
            let mark = 0x40000000 | (rand::random::<u32>() & 0x3fffffff);
            let priority = 10000 + rand::random::<u32>() % 20000;
            Plan::unused(mark, priority, &before).then_some((mark, priority))
        })
        .context("cannot allocate a private fallback policy table")?;
    let mut entry = Entry {
        context: context.clone(),
        plan: Plan {
            target,
            selection,
            mark,
            priority,
            namespace: before["namespace"].clone(),
        },
        token: CancellationToken::new(),
        installed: [false; 2],
        records: [None, None],
    };
    watch.refresh(id, &entry.token);
    let result = (|| {
        // Exclusive add only. Success is the ownership boundary; never claim an EEXIST object.
        for kind in [Kind::Route, Kind::Rule] {
            kernel.change(&context, &entry.plan, kind, true)?;
            entry.installed[kind as usize] = true;
        }
        let after = kernel.snapshot(&context)?;
        for kind in [Kind::Route, Kind::Rule] {
            let found: Vec<_> = after[kind.field()]
                .as_array()
                .context("invalid post-install snapshot")?
                .iter()
                .filter(|v| entry.plan.matches(kind, v))
                .collect();
            ensure!(found.len() == 1, "installed fallback object changed");
            entry.records[kind as usize] = Some(found[0].clone());
        }
        ensure!(
            entry.intact(&after)
                && policy::select(target, &view(&after, entries, &context, Some(&entry)))
                    .is_some_and(|s| s == entry.plan.selection),
            "fallback network changed during acquisition"
        );
        ensure!(
            !entry.token.is_cancelled(),
            "fallback acquisition exceeded validation deadline"
        );
        Ok(())
    })();
    if let Err(error) = result {
        entry.token.cancel();
        if let Ok(snapshot) = kernel.snapshot(&context) {
            entry.cleanup(kernel, &snapshot);
        }
        if entry.installed.iter().any(|b| *b) {
            entries.insert(id, entry);
        } else {
            watch.remove(id);
        }
        return Err(error);
    }
    context.socket_mark = Some(mark);
    let token = entry.token.clone();
    let source = entry.plan.selection.source;
    entries.insert(id, entry);
    watch.refresh(id, &token);
    let guard = Guard {
        id,
        sender: sender
            .upgrade()
            .context("gateway lease caller disappeared")?,
    };
    Ok(Some(GatewayRoute::new(
        source,
        context,
        token,
        Box::new(guard),
    )))
}
fn maintain<K: Kernel>(kernel: &K, entries: &mut BTreeMap<u64, Entry>, watch: &Watch) {
    let mut contexts = Vec::new();
    for e in entries.values() {
        if !contexts
            .iter()
            .any(|c: &SocketContext| c.netns == e.context.netns)
        {
            contexts.push(e.context.clone());
        }
    }
    for context in contexts {
        let snapshot = kernel.snapshot(&context);
        let clean = snapshot
            .as_ref()
            .ok()
            .map(|s| view(s, entries, &context, None));
        entries.retain(|id, e| {
            if e.context.netns != context.netns {
                return true;
            }
            if !snapshot.as_ref().ok().is_some_and(|s| e.intact(s))
                || !clean.as_ref().is_some_and(|s| {
                    policy::select(e.plan.target, s).is_some_and(|p| p == e.plan.selection)
                })
            {
                e.token.cancel();
            }
            if e.token.is_cancelled() {
                if let Ok(s) = &snapshot {
                    e.cleanup(kernel, s);
                }
            } else {
                watch.refresh(*id, &e.token);
            }
            let keep = e.installed.iter().any(|b| *b);
            if !keep {
                watch.remove(*id);
            }
            keep
        });
    }
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
