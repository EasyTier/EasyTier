use std::{fmt::Debug, future::Future, pin::Pin, sync::Arc, time::Duration};

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    config::{DEFAULT_CONNECTION_PRIORITY, ListenerConfig},
    events::{CoreEvent, CoreEventSink},
    socket::{SocketContext, SocketListener},
};

pub mod plan;
#[cfg(any(
    test,
    all(
        feature = "wasm-host-tunnel",
        not(feature = "wasm-host-tunnel-outbound")
    )
))]
pub(crate) mod queue;
pub mod transport;

pub trait ExternalListenerFactory<Accepted>: Send + Sync + 'static
where
    Accepted: Send + 'static,
{
    fn supports_scheme(&self, scheme: &str) -> bool;

    /// Tells the user what an unsupported scheme needs to work on this host.
    fn unavailable_reason(&self, _scheme: &str) -> Option<String> {
        None
    }

    fn create(
        &self,
        request: ExternalListenerRequest,
    ) -> Box<dyn SocketListener<Accepted = Accepted>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalListenerRequest {
    pub url: Url,
    pub socket_context: SocketContext,
}

/// One listener supplied by the Host rather than the portable TOML model.
/// Host listeners are mandatory: startup fails when one cannot bind.
pub type HostListenerRegistration = ExternalListenerRequest;

#[async_trait]
pub trait AcceptedSocketHandler<Accepted>: Send + Sync {
    async fn handle_accepted_socket(&self, accepted: Accepted) -> anyhow::Result<()>;
}

#[async_trait]
impl<Accepted, F, Fut> AcceptedSocketHandler<Accepted> for F
where
    Accepted: Send + 'static,
    F: Fn(Accepted) -> Fut + Send + Sync,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    async fn handle_accepted_socket(&self, accepted: Accepted) -> anyhow::Result<()> {
        self(accepted).await
    }
}

#[derive(Debug)]
struct RunningListener {
    config: ListenerConfig,
    other_priorities: Vec<u32>,
}

#[derive(Debug, Default)]
pub(crate) struct RunningListenerRegistry {
    listeners: std::sync::Mutex<Vec<RunningListener>>,
}

impl RunningListenerRegistry {
    pub(crate) fn listener_configs(&self) -> Vec<ListenerConfig> {
        self.listeners
            .lock()
            .unwrap()
            .iter()
            .map(|listener| listener.config.clone())
            .collect()
    }

    pub(crate) fn running_listeners(&self) -> Vec<Url> {
        self.listeners
            .lock()
            .unwrap()
            .iter()
            .map(|listener| listener.config.url.clone())
            .collect()
    }

    fn register(self: &Arc<Self>, url: Url, priority: u32) -> RunningListenerRegistration {
        let mut listeners = self.listeners.lock().unwrap();
        if let Some(listener) = listeners.iter_mut().find(|entry| entry.config.url == url) {
            listener
                .other_priorities
                .push(listener.config.priority.max(priority));
            listener.config.priority = listener.config.priority.min(priority);
        } else {
            listeners.push(RunningListener {
                config: ListenerConfig::new(url.clone(), priority),
                other_priorities: Vec::new(),
            });
        }
        RunningListenerRegistration {
            registry: self.clone(),
            url,
            priority,
        }
    }

    fn unregister(&self, url: &Url, priority: u32) {
        let mut listeners = self.listeners.lock().unwrap();
        let Some(index) = listeners.iter().position(|entry| &entry.config.url == url) else {
            return;
        };
        let listener = &mut listeners[index];
        if listener.other_priorities.is_empty() {
            listeners.remove(index);
        } else if listener.config.priority == priority {
            let next = listener
                .other_priorities
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| *p)
                .unwrap()
                .0;
            listener.config.priority = listener.other_priorities.swap_remove(next);
        } else {
            let removed = listener
                .other_priorities
                .iter()
                .position(|p| *p == priority)
                .unwrap();
            listener.other_priorities.swap_remove(removed);
        }
    }
}

struct RunningListenerRegistration {
    registry: Arc<RunningListenerRegistry>,
    url: Url,
    priority: u32,
}

impl Drop for RunningListenerRegistration {
    fn drop(&mut self) {
        self.registry.unregister(&self.url, self.priority);
    }
}

impl crate::connectivity::LocalListenerUrls for RunningListenerRegistry {
    fn local_listener_urls(&self) -> Vec<Url> {
        self.running_listeners()
    }

    fn local_listener_configs(&self) -> Vec<ListenerConfig> {
        self.listener_configs()
    }
}

type ListenerCreatorArc<Accepted> =
    Arc<dyn Fn() -> Box<dyn SocketListener<Accepted = Accepted>> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct ListenerFactory<Accepted> {
    creator: ListenerCreatorArc<Accepted>,
    must_succeed: bool,
    priority: u32,
}

impl<Accepted> ListenerFactory<Accepted> {
    pub(crate) fn new<C>(creator: C, must_succeed: bool) -> Self
    where
        C: Fn() -> Box<dyn SocketListener<Accepted = Accepted>> + Send + Sync + 'static,
    {
        Self::new_with_priority(creator, must_succeed, DEFAULT_CONNECTION_PRIORITY)
    }

    pub(crate) fn new_with_priority<C>(creator: C, must_succeed: bool, priority: u32) -> Self
    where
        C: Fn() -> Box<dyn SocketListener<Accepted = Accepted>> + Send + Sync + 'static,
    {
        Self {
            creator: Arc::new(creator),
            must_succeed,
            priority,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ListenerManagerOptions {
    pub listen_retry_delay: Duration,
    pub accept_retry_delay: Duration,
}

impl Default for ListenerManagerOptions {
    fn default() -> Self {
        Self {
            listen_retry_delay: Duration::from_millis(100),
            accept_retry_delay: Duration::from_millis(100),
        }
    }
}

pub struct ListenerManager<Accepted, H: ?Sized> {
    factories: Vec<ListenerFactory<Accepted>>,
    handler: Arc<H>,
    events: Arc<dyn CoreEventSink>,
    registry: Arc<RunningListenerRegistry>,
    options: ListenerManagerOptions,
    operation: Mutex<()>,
    cancel: CancellationToken,
    tasks: Mutex<JoinSet<()>>,
    handler_tasks: Arc<Mutex<JoinSet<()>>>,
    accepted_tasks: AcceptedTaskSpawner,
    accepted_task_rx: std::sync::Mutex<Option<mpsc::UnboundedReceiver<AcceptedTask>>>,
}

type AcceptedTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[derive(Clone)]
struct AcceptedTaskSpawner {
    tx: mpsc::UnboundedSender<AcceptedTask>,
}

impl AcceptedTaskSpawner {
    fn new() -> (Self, mpsc::UnboundedReceiver<AcceptedTask>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, rx)
    }

    fn spawn<F>(&self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.tx.send(Box::pin(future)).is_err() {
            tracing::warn!("accepted socket handler task runner stopped");
        }
    }
}

impl<Accepted, H> ListenerManager<Accepted, H>
where
    Accepted: Send + 'static,
    H: AcceptedSocketHandler<Accepted> + ?Sized + 'static,
{
    pub fn new_with_events(handler: Arc<H>, events: Arc<dyn CoreEventSink>) -> Self {
        Self::new_with_options(handler, events, ListenerManagerOptions::default())
    }

    pub fn new_with_options(
        handler: Arc<H>,
        events: Arc<dyn CoreEventSink>,
        options: ListenerManagerOptions,
    ) -> Self {
        Self::new_with_registry(
            handler,
            events,
            Arc::new(RunningListenerRegistry::default()),
            options,
        )
    }

    pub(crate) fn new_with_registry(
        handler: Arc<H>,
        events: Arc<dyn CoreEventSink>,
        registry: Arc<RunningListenerRegistry>,
        options: ListenerManagerOptions,
    ) -> Self {
        let (accepted_tasks, accepted_task_rx) = AcceptedTaskSpawner::new();
        Self {
            factories: Vec::new(),
            handler,
            events,
            registry,
            options,
            operation: Mutex::new(()),
            cancel: CancellationToken::new(),
            tasks: Mutex::new(JoinSet::new()),
            handler_tasks: Arc::new(Mutex::new(JoinSet::new())),
            accepted_tasks,
            accepted_task_rx: std::sync::Mutex::new(Some(accepted_task_rx)),
        }
    }

    pub fn add_listener<C>(&mut self, creator: C, must_succeed: bool)
    where
        C: Fn() -> Box<dyn SocketListener<Accepted = Accepted>> + Send + Sync + 'static,
    {
        self.add_listener_with_priority(creator, must_succeed, DEFAULT_CONNECTION_PRIORITY);
    }

    pub fn add_listener_with_priority<C>(&mut self, creator: C, must_succeed: bool, priority: u32)
    where
        C: Fn() -> Box<dyn SocketListener<Accepted = Accepted>> + Send + Sync + 'static,
    {
        self.factories.push(ListenerFactory::new_with_priority(
            creator,
            must_succeed,
            priority,
        ));
    }

    pub(crate) fn add_factory(&mut self, factory: ListenerFactory<Accepted>) {
        self.factories.push(factory);
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        if self.cancel.is_cancelled() {
            anyhow::bail!("listener manager is stopped");
        }
        let accepted_task_rx = self
            .accepted_task_rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow::anyhow!("listener manager is one-shot and already ran"))?;
        let mut initial_listeners = Vec::with_capacity(self.factories.len());
        for factory in &self.factories {
            let listener = if factory.must_succeed {
                let listener = tokio::select! {
                    _ = self.cancel.cancelled() => {
                        anyhow::bail!("listener manager stopped during startup")
                    }
                    result = listen_once(factory.creator.clone()) => {
                        result.with_context(|| "required listener failed to start")?
                    }
                };
                Some(listener)
            } else {
                None
            };
            initial_listeners.push(listener.map(|listener| (listener, factory.priority)));
        }
        if self.cancel.is_cancelled() {
            anyhow::bail!("listener manager stopped during startup");
        }
        let initial_listeners = initial_listeners
            .into_iter()
            .map(|listener| {
                listener.map(|(listener, priority)| {
                    RegisteredListener::new(
                        listener,
                        self.events.clone(),
                        self.registry.clone(),
                        priority,
                    )
                })
            })
            .collect::<Vec<_>>();

        let mut tasks = self.tasks.lock().await;
        tasks.spawn(run_accepted_task_runner(
            accepted_task_rx,
            self.handler_tasks.clone(),
            self.cancel.clone(),
        ));

        for (factory, initial_listener) in self.factories.iter().zip(initial_listeners) {
            let cancel = self.cancel.clone();
            let listener = run_listener(
                (factory.creator.clone(), factory.priority),
                self.handler.clone(),
                self.events.clone(),
                self.registry.clone(),
                self.options.clone(),
                self.accepted_tasks.clone(),
                initial_listener,
            );
            tasks.spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = listener => {}
                }
            });
        }

        Ok(())
    }

    pub async fn stop(&self) {
        self.cancel.cancel();
        let _operation = self.operation.lock().await;
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        drop(tasks);

        let mut handler_tasks = self.handler_tasks.lock().await;
        handler_tasks.abort_all();
        while handler_tasks.join_next().await.is_some() {}
    }
}

async fn listen_once<Accepted>(
    creator: ListenerCreatorArc<Accepted>,
) -> anyhow::Result<Box<dyn SocketListener<Accepted = Accepted>>>
where
    Accepted: Send + 'static,
{
    let mut listener = creator();
    listener
        .listen()
        .await
        .with_context(|| format!("failed to listen on {}", listener.local_url()))?;
    Ok(listener)
}

async fn run_listener<Accepted, H>(
    (creator, priority): (ListenerCreatorArc<Accepted>, u32),
    handler: Arc<H>,
    events: Arc<dyn CoreEventSink>,
    registry: Arc<RunningListenerRegistry>,
    options: ListenerManagerOptions,
    accepted_tasks: AcceptedTaskSpawner,
    mut initial_listener: Option<RegisteredListener<Accepted>>,
) where
    Accepted: Send + 'static,
    H: AcceptedSocketHandler<Accepted> + ?Sized + 'static,
{
    let mut listen_error_count: usize = 0;
    loop {
        let registered_listener = match initial_listener.take() {
            Some(listener) => listener,
            None => {
                let mut listener = creator();
                match listener.listen().await {
                    Ok(()) => {
                        listen_error_count = 0;
                        RegisteredListener::new(
                            listener,
                            events.clone(),
                            registry.clone(),
                            priority,
                        )
                    }
                    Err(error) => {
                        listen_error_count = listen_error_count.saturating_add(1);
                        events.emit(CoreEvent::ListenerAddFailed {
                            url: listener.local_url(),
                            error: format!("{error:?}"),
                            retry_count: listen_error_count,
                            will_retry: true,
                        });
                        tracing::error!(?error, ?listener, "listener listen error");
                        drop(listener);
                        crate::foundation::time::sleep(options.listen_retry_delay).await;
                        continue;
                    }
                }
            }
        };
        let mut listener = registered_listener.listener;
        let registration = registered_listener.registration;

        loop {
            let listener_url = listener.local_url();
            let accepted = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    events.emit(CoreEvent::ListenerAcceptFailed {
                        url: listener_url.clone(),
                        error: format!("{error:?}"),
                    });
                    tracing::error!(?error, ?listener, "listener accept error");
                    break;
                }
            };

            events.emit(CoreEvent::ListenerSocketAccepted {
                url: listener_url.clone(),
            });
            let handler = handler.clone();
            let events = events.clone();
            accepted_tasks.spawn(async move {
                if let Err(error) = handler.handle_accepted_socket(accepted).await {
                    events.emit(CoreEvent::ListenerAcceptedSocketHandleFailed {
                        url: listener_url,
                        error: format!("{error:?}"),
                    });
                }
            });
        }
        drop(listener);
        drop(registration);
        crate::foundation::time::sleep(options.accept_retry_delay).await;
    }
}

async fn run_accepted_task_runner(
    mut accepted_task_rx: mpsc::UnboundedReceiver<AcceptedTask>,
    handler_tasks: Arc<Mutex<JoinSet<()>>>,
    cancel: CancellationToken,
) {
    // Preserve the reaping deadline when new accepts win the select.
    let mut reap_interval = crate::foundation::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            maybe_task = accepted_task_rx.recv() => {
                match maybe_task {
                    Some(task) => {
                        handler_tasks.lock().await.spawn(task);
                    }
                    None => break,
                }
            }
            _ = reap_interval.tick() => {
                let mut handler_tasks = handler_tasks.lock().await;
                while let Some(task) = handler_tasks.try_join_next() {
                    if let Err(error) = task {
                        tracing::error!(?error, "accepted socket handler task failed");
                    }
                }
            }
        }
    }

    let mut handler_tasks = handler_tasks.lock().await;
    if cancel.is_cancelled() {
        handler_tasks.abort_all();
    }
    while let Some(task) = handler_tasks.join_next().await {
        if let Err(error) = task {
            tracing::error!(?error, "accepted socket handler task failed");
        }
    }
}

struct RegisteredListener<Accepted>
where
    Accepted: Send + 'static,
{
    listener: Box<dyn SocketListener<Accepted = Accepted>>,
    registration: ListenerRegistration,
}

impl<Accepted> RegisteredListener<Accepted>
where
    Accepted: Send + 'static,
{
    fn new(
        listener: Box<dyn SocketListener<Accepted = Accepted>>,
        events: Arc<dyn CoreEventSink>,
        registry: Arc<RunningListenerRegistry>,
        priority: u32,
    ) -> Self {
        let url = listener.local_url();
        let registry = registry.register(url.clone(), priority);
        events.emit(CoreEvent::ListenerAdded {
            url: url.clone(),
            connection_counter: listener.connection_counter(),
        });
        Self {
            listener,
            registration: ListenerRegistration {
                url,
                events,
                registry: Some(registry),
            },
        }
    }
}

struct ListenerRegistration {
    url: Url,
    events: Arc<dyn CoreEventSink>,
    registry: Option<RunningListenerRegistration>,
}

impl Drop for ListenerRegistration {
    fn drop(&mut self) {
        drop(self.registry.take());
        self.events.emit(CoreEvent::ListenerRemoved {
            url: self.url.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        fmt,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use super::*;

    #[derive(Debug)]
    struct MockListener {
        url: Url,
        listen_results: Arc<Mutex<VecDeque<anyhow::Result<()>>>>,
        accepts: Arc<Mutex<VecDeque<anyhow::Result<usize>>>>,
        listen_count: Arc<AtomicUsize>,
        drop_count: Arc<AtomicUsize>,
    }

    impl Drop for MockListener {
        fn drop(&mut self) {
            self.drop_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[async_trait]
    impl SocketListener for MockListener {
        type Accepted = usize;

        async fn listen(&mut self) -> anyhow::Result<()> {
            self.listen_count.fetch_add(1, Ordering::Relaxed);
            self.listen_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            let next_accept = self.accepts.lock().unwrap().pop_front();
            match next_accept {
                Some(ret) => ret,
                None => std::future::pending().await,
            }
        }

        fn local_url(&self) -> Url {
            self.url.clone()
        }
    }

    #[derive(Debug)]
    struct BlockingListenListener {
        started: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl SocketListener for BlockingListenListener {
        type Accepted = usize;

        async fn listen(&mut self) -> anyhow::Result<()> {
            self.started.notify_one();
            std::future::pending().await
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            std::future::pending().await
        }

        fn local_url(&self) -> Url {
            "mock://blocking-start".parse().unwrap()
        }
    }

    #[derive(Debug, Default)]
    struct MockHandler {
        accepted: Mutex<Vec<usize>>,
        accepted_notify: tokio::sync::Notify,
    }

    #[async_trait]
    impl AcceptedSocketHandler<usize> for MockHandler {
        async fn handle_accepted_socket(&self, accepted: usize) -> anyhow::Result<()> {
            self.accepted.lock().unwrap().push(accepted);
            self.accepted_notify.notify_one();
            Ok(())
        }
    }

    #[derive(Default)]
    struct Events {
        events: Mutex<Vec<CoreEvent>>,
    }

    impl Debug for Events {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Events").finish()
        }
    }

    impl CoreEventSink for Events {
        fn emit(&self, event: CoreEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    #[test]
    fn running_listener_registry_reference_counts_duplicate_urls() {
        let registry = Arc::new(RunningListenerRegistry::default());
        let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        let first = registry.register(url.clone(), 7);
        assert_eq!(
            registry.listener_configs(),
            vec![ListenerConfig::new(url.clone(), 7)]
        );
        let second = registry.register(url.clone(), 3);
        assert_eq!(
            registry.listener_configs(),
            vec![ListenerConfig::new(url.clone(), 3)]
        );
        assert_eq!(registry.running_listeners(), vec![url.clone()]);

        let preferred = registry.register(url.clone(), 1);
        drop(preferred);
        assert_eq!(registry.listener_configs()[0].priority, 3);
        drop(first);
        assert_eq!(registry.running_listeners(), vec![url.clone()]);
        drop(second);
        assert!(registry.running_listeners().is_empty());
    }

    #[tokio::test]
    async fn required_listener_reuses_successful_initial_listen() {
        let handler = Arc::new(MockHandler::default());
        let events = Arc::new(Events::default());
        let listen_count = Arc::new(AtomicUsize::new(0));
        let drop_count = Arc::new(AtomicUsize::new(0));
        let accepts = Arc::new(Mutex::new(VecDeque::from([Ok::<_, anyhow::Error>(7)])));
        let mut manager = ListenerManager::new_with_options(
            handler.clone(),
            events.clone(),
            ListenerManagerOptions {
                accept_retry_delay: Duration::from_millis(1),
                listen_retry_delay: Duration::from_millis(1),
            },
        );

        let listener_accepts = accepts.clone();
        let listener_listen_count = listen_count.clone();
        let listener_drop_count = drop_count.clone();
        manager.add_listener(
            move || {
                Box::new(MockListener {
                    url: "mock://required".parse().unwrap(),
                    listen_results: Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
                    accepts: listener_accepts.clone(),
                    listen_count: listener_listen_count.clone(),
                    drop_count: listener_drop_count.clone(),
                })
            },
            true,
        );

        manager.run().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), handler.accepted_notify.notified())
            .await
            .expect("required listener did not handle the accepted socket");

        assert_eq!(listen_count.load(Ordering::Relaxed), 1);
        assert_eq!(handler.accepted.lock().unwrap().as_slice(), &[7]);
        assert!(
            events
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, CoreEvent::ListenerAdded { .. }))
        );
    }

    #[tokio::test]
    async fn optional_listener_retries_until_listen_succeeds() {
        let handler = Arc::new(MockHandler::default());
        let events = Arc::new(Events::default());
        let listen_count = Arc::new(AtomicUsize::new(0));
        let listen_results = Arc::new(Mutex::new(VecDeque::from([
            Err(anyhow::anyhow!("not ready")),
            Ok(()),
        ])));
        let accepts = Arc::new(Mutex::new(VecDeque::from([Ok::<_, anyhow::Error>(3)])));
        let mut manager = ListenerManager::new_with_options(
            handler.clone(),
            events.clone(),
            ListenerManagerOptions {
                accept_retry_delay: Duration::from_millis(1),
                listen_retry_delay: Duration::from_millis(1),
            },
        );

        let listener_results = listen_results.clone();
        let listener_accepts = accepts.clone();
        let listener_listen_count = listen_count.clone();
        manager.add_listener(
            move || {
                Box::new(MockListener {
                    url: "mock://optional".parse().unwrap(),
                    listen_results: listener_results.clone(),
                    accepts: listener_accepts.clone(),
                    listen_count: listener_listen_count.clone(),
                    drop_count: Arc::new(AtomicUsize::new(0)),
                })
            },
            false,
        );

        manager.run().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), handler.accepted_notify.notified())
            .await
            .expect("optional listener did not handle the accepted socket after retry");

        assert!(listen_count.load(Ordering::Relaxed) >= 2);
        assert_eq!(handler.accepted.lock().unwrap().as_slice(), &[3]);
        assert!(events.events.lock().unwrap().iter().any(|event| matches!(
            event,
            CoreEvent::ListenerAddFailed {
                will_retry: true,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn required_listener_failure_does_not_leave_partial_tasks_running() {
        let handler = Arc::new(MockHandler::default());
        let events = Arc::new(Events::default());
        let first_accepts = Arc::new(Mutex::new(VecDeque::from([Ok::<_, anyhow::Error>(9)])));
        let mut manager = ListenerManager::new_with_options(
            handler.clone(),
            events.clone(),
            ListenerManagerOptions {
                accept_retry_delay: Duration::from_millis(1),
                listen_retry_delay: Duration::from_millis(1),
            },
        );

        let first_accepts_clone = first_accepts.clone();
        manager.add_listener(
            move || {
                Box::new(MockListener {
                    url: "mock://first".parse().unwrap(),
                    listen_results: Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
                    accepts: first_accepts_clone.clone(),
                    listen_count: Arc::new(AtomicUsize::new(0)),
                    drop_count: Arc::new(AtomicUsize::new(0)),
                })
            },
            true,
        );
        manager.add_listener(
            move || {
                Box::new(MockListener {
                    url: "mock://second".parse().unwrap(),
                    listen_results: Arc::new(Mutex::new(VecDeque::from([Err(anyhow::anyhow!(
                        "bind failed"
                    ))]))),
                    accepts: Arc::new(Mutex::new(VecDeque::new())),
                    listen_count: Arc::new(AtomicUsize::new(0)),
                    drop_count: Arc::new(AtomicUsize::new(0)),
                })
            },
            true,
        );

        let error = manager.run().await.unwrap_err();
        assert!(format!("{error:#}").contains("mock://second"));
        crate::foundation::time::sleep(Duration::from_millis(20)).await;
        assert!(handler.accepted.lock().unwrap().is_empty());
        assert!(
            events
                .events
                .lock()
                .unwrap()
                .iter()
                .all(|event| !matches!(event, CoreEvent::ListenerAdded { .. }))
        );
    }

    #[tokio::test]
    async fn manager_owned_closure_handler_handles_accepted_socket() {
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ListenerManager::new_with_options(
            Arc::new({
                let accepted = accepted.clone();
                move |value| {
                    let accepted = accepted.clone();
                    async move {
                        accepted.lock().unwrap().push(value);
                        Ok(())
                    }
                }
            }),
            Arc::new(Events::default()),
            ListenerManagerOptions {
                accept_retry_delay: Duration::from_millis(1),
                listen_retry_delay: Duration::from_millis(1),
            },
        );

        manager.add_listener(
            move || {
                Box::new(MockListener {
                    url: "mock://closure".parse().unwrap(),
                    listen_results: Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
                    accepts: Arc::new(Mutex::new(VecDeque::from([Ok::<_, anyhow::Error>(11)]))),
                    listen_count: Arc::new(AtomicUsize::new(0)),
                    drop_count: Arc::new(AtomicUsize::new(0)),
                })
            },
            true,
        );

        manager.run().await.unwrap();
        crate::foundation::time::sleep(Duration::from_millis(20)).await;

        assert_eq!(accepted.lock().unwrap().as_slice(), &[11]);
    }

    #[derive(Debug)]
    struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    #[derive(Debug)]
    struct DropSignalListener {
        url: Url,
        listen_results: Arc<Mutex<VecDeque<anyhow::Result<()>>>>,
        accepts: Arc<Mutex<VecDeque<anyhow::Result<DropSignal>>>>,
    }

    #[async_trait]
    impl SocketListener for DropSignalListener {
        type Accepted = DropSignal;

        async fn listen(&mut self) -> anyhow::Result<()> {
            self.listen_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            let next_accept = self.accepts.lock().unwrap().pop_front();
            match next_accept {
                Some(ret) => ret,
                None => std::future::pending().await,
            }
        }

        fn local_url(&self) -> Url {
            self.url.clone()
        }
    }

    #[derive(Debug)]
    struct PendingHandler;

    #[async_trait]
    impl AcceptedSocketHandler<DropSignal> for PendingHandler {
        async fn handle_accepted_socket(&self, accepted: DropSignal) -> anyhow::Result<()> {
            let _accepted = accepted;
            std::future::pending::<()>().await;
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn continuous_accepts_do_not_prevent_completed_handler_reaping() {
        let (spawner, rx) = AcceptedTaskSpawner::new();
        let handler_tasks = Arc::new(tokio::sync::Mutex::new(JoinSet::new()));
        let cancel = CancellationToken::new();
        let runner = tokio::spawn(run_accepted_task_runner(
            rx,
            handler_tasks.clone(),
            cancel.clone(),
        ));

        // Keep accepting more frequently than the one-second reaping period.
        // Waiting for completion ensures that retained entries are finished tasks.
        for _ in 0..100 {
            let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
            spawner.spawn(async move {
                completed_tx.send(()).unwrap();
            });
            completed_rx.await.unwrap();
            tokio::time::advance(Duration::from_millis(100)).await;
            tokio::task::yield_now().await;
        }

        let retained = handler_tasks.lock().await.len();
        cancel.cancel();
        runner.await.unwrap();

        assert!(
            retained <= 10,
            "continuous accepts retained {retained} completed handlers"
        );
        assert!(handler_tasks.lock().await.is_empty());
    }

    #[tokio::test]
    async fn stop_joins_in_flight_handler_tasks_and_is_one_shot() {
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel();
        let mut manager = ListenerManager::new_with_options(
            Arc::new(PendingHandler),
            Arc::new(Events::default()),
            ListenerManagerOptions {
                accept_retry_delay: Duration::from_millis(1),
                listen_retry_delay: Duration::from_millis(1),
            },
        );
        let accepts = Arc::new(Mutex::new(VecDeque::from([Ok::<_, anyhow::Error>(
            DropSignal(Some(drop_tx)),
        )])));
        let listener_accepts = accepts.clone();
        manager.add_listener(
            move || {
                Box::new(DropSignalListener {
                    url: "mock://drop".parse().unwrap(),
                    listen_results: Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
                    accepts: listener_accepts.clone(),
                })
            },
            true,
        );

        manager.run().await.unwrap();
        crate::foundation::time::sleep(Duration::from_millis(20)).await;
        manager.stop().await;

        crate::foundation::time::timeout(Duration::from_secs(1), drop_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(manager.run().await.is_err());
    }

    #[tokio::test]
    async fn stop_interrupts_required_listener_startup() {
        let started = Arc::new(tokio::sync::Notify::new());
        let mut manager = ListenerManager::new_with_events(
            Arc::new(MockHandler::default()),
            Arc::new(Events::default()),
        );
        let listener_started = started.clone();
        manager.add_listener(
            move || {
                Box::new(BlockingListenListener {
                    started: listener_started.clone(),
                })
            },
            true,
        );
        let manager = Arc::new(manager);
        let run_task = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.run().await })
        };

        crate::foundation::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        manager.stop().await;

        assert!(run_task.await.unwrap().is_err());
        assert!(manager.tasks.lock().await.is_empty());
    }

    #[tokio::test]
    async fn listen_recovery_keeps_in_flight_handler_tasks_until_manager_drop() {
        let (drop_tx, mut drop_rx) = tokio::sync::oneshot::channel();
        let listen_results = Arc::new(Mutex::new(
            std::iter::once(Ok(()))
                .chain((0..8).map(|_| Err(anyhow::anyhow!("bind failed"))))
                .collect::<VecDeque<_>>(),
        ));
        let accepts = Arc::new(Mutex::new(VecDeque::from([
            Ok::<_, anyhow::Error>(DropSignal(Some(drop_tx))),
            Err(anyhow::anyhow!("accept failed")),
        ])));
        let events = Arc::new(Events::default());
        let mut manager = ListenerManager::new_with_options(
            Arc::new(PendingHandler),
            events.clone(),
            ListenerManagerOptions {
                accept_retry_delay: Duration::from_millis(1),
                listen_retry_delay: Duration::from_millis(1),
            },
        );
        let listener_results = listen_results.clone();
        let listener_accepts = accepts.clone();
        manager.add_listener(
            move || {
                Box::new(DropSignalListener {
                    url: "mock://retrying".parse().unwrap(),
                    listen_results: listener_results.clone(),
                    accepts: listener_accepts.clone(),
                })
            },
            true,
        );

        manager.run().await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let recovered = {
                    let events = events.events.lock().unwrap();
                    assert!(events.iter().all(|event| !matches!(
                        event,
                        CoreEvent::ListenerAddFailed {
                            will_retry: false,
                            ..
                        }
                    )));
                    events
                        .iter()
                        .filter(|event| matches!(event, CoreEvent::ListenerAdded { .. }))
                        .count()
                        == 2
                };
                if recovered {
                    break;
                }
                crate::foundation::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        assert!(matches!(
            drop_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));

        drop(manager);
        crate::foundation::time::timeout(Duration::from_secs(1), drop_rx)
            .await
            .unwrap()
            .unwrap();
    }
}
