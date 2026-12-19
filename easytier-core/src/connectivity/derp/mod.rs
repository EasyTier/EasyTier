mod client;
mod crypto;
mod session;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
};

use anyhow::{Result, ensure};
use crypto_box::SecretKey;
use futures::{StreamExt, stream::FuturesUnordered};
use parking_lot::Mutex;
use rand::{Rng, rngs::OsRng};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    foundation::time::{Duration, sleep, timeout},
    host::dns::DnsResolver,
    peers::overlay::{HandshakeRole, OverlayAdapter, OverlayIngress, OverlayPeer},
    socket::tcp::{TcpBindOptions, VirtualTcpSocketFactory},
};
use client::{Dialer, RelayConnector};
use crypto::Keys;
use session::{BackendId, Event, Session};

type Key = [u8; 32];
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DIALS: usize = 4;

fn endpoints(entries: Vec<Url>) -> Result<Vec<Url>> {
    ensure!(!entries.is_empty(), "DERP requires an explicit endpoint");
    let mut unique = Vec::new();
    for entry in entries {
        ensure!(
            entry.scheme() == "derp"
                && entry.host().is_some()
                && entry.port() != Some(0)
                && entry.username().is_empty()
                && entry.password().is_none()
                && matches!(entry.path(), "" | "/")
                && entry.query().is_none()
                && entry.fragment().is_none(),
            "expected derp://host[:port]"
        );
        let authority = &entry[url::Position::BeforeHost..url::Position::AfterPort];
        let url = Url::parse(&format!("https://{authority}/derp"))?;
        if !unique.contains(&url) {
            unique.push(url);
        }
    }
    Ok(unique)
}

pub type DerpPeer<H> = OverlayPeer<DerpAdapter<Dialer<H>>>;

pub struct DerpAdapter<Connector> {
    dialer: Connector,
    endpoints: Vec<Url>,
    keys: Arc<Keys>,
}

impl<H: VirtualTcpSocketFactory> DerpAdapter<Dialer<H>> {
    pub async fn new(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        bind: TcpBindOptions,
        entries: Vec<Url>,
        name: String,
        secret: String,
    ) -> Result<Self> {
        let endpoints = endpoints(entries)?;
        #[cfg(target_arch = "wasm32")]
        let keys = Keys::derive(&name, &secret)?;
        #[cfg(not(target_arch = "wasm32"))]
        let keys = tokio::task::spawn_blocking(move || Keys::derive(&name, &secret)).await??;
        Ok(Self {
            dialer: Dialer { host, dns, bind },
            endpoints,
            keys: Arc::new(keys),
        })
    }
}

#[async_trait::async_trait]
impl<Connector: RelayConnector> OverlayAdapter for DerpAdapter<Connector> {
    async fn run(&self, ingress: OverlayIngress) -> Result<()> {
        let network = Network::new(ingress, self.keys.clone());
        network.run(&self.dialer, &self.endpoints).await;
        Ok(())
    }
}

struct Network {
    identity: SecretKey,
    ingress: OverlayIngress,
    keys: Arc<Keys>,
    servers: Mutex<HashMap<Key, CancellationToken>>,
    dials: Semaphore,
}

struct Registration<'network> {
    network: &'network Network,
    server: Key,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.network
            .servers
            .lock()
            .remove(&self.server)
            .unwrap()
            .cancel();
    }
}

impl Network {
    fn new(ingress: OverlayIngress, keys: Arc<Keys>) -> Self {
        Self {
            identity: SecretKey::generate(&mut OsRng),
            ingress,
            keys,
            servers: Mutex::default(),
            dials: Semaphore::new(MAX_DIALS),
        }
    }

    fn register(&self, server: Key) -> Result<Registration<'_>, CancellationToken> {
        let mut servers = self.servers.lock();
        if let Some(existing) = servers.get(&server) {
            return Err(existing.clone());
        }
        servers.insert(server, CancellationToken::new());
        Ok(Registration {
            network: self,
            server,
        })
    }

    async fn run(&self, dialer: &impl RelayConnector, urls: &[Url]) {
        let (events, inbox) = mpsc::channel(256);
        let mut entries: FuturesUnordered<_> = urls
            .iter()
            .map(|url| self.maintain(dialer, url, &events))
            .collect();
        tokio::select! {
            _ = entries.next() => {},
            _ = Session::new(self).run(inbox) => {},
        }
    }

    async fn maintain(
        &self,
        dialer: &impl RelayConnector,
        url: &Url,
        events: &mpsc::Sender<Event>,
    ) {
        let (addresses, _) = watch::channel(Vec::new());
        let mut running = HashSet::new();
        let mut workers = FuturesUnordered::new();
        let refresh = async {
            loop {
                match timeout(DIAL_TIMEOUT, dialer.resolve(url)).await {
                    Ok(Ok(addrs)) => {
                        addresses.send_replace(addrs);
                        sleep(Duration::from_secs(60)).await;
                    }
                    error => {
                        tracing::warn!(%url, ?error, "DERP resolution failed");
                        sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        };
        tokio::pin!(refresh);
        let mut updates = addresses.subscribe();
        loop {
            for &address in updates.borrow_and_update().iter() {
                if running.insert(address) {
                    let mut current = addresses.subscribe();
                    workers.push(async move {
                        let retry = async {
                            let mut delay = 1;
                            loop {
                                match self.connect(dialer, url, address, events).await {
                                    Ok(()) => delay = 1,
                                    Err(error) => {
                                        tracing::warn!(%address, %url, %error, "DERP dial failed");
                                        delay = (delay * 2).min(60);
                                    }
                                }
                                let jitter = rand::thread_rng().gen_range(0..1000);
                                sleep(Duration::from_millis(delay * 1000 + jitter)).await;
                            }
                        };
                        tokio::select! {
                            _ = current.wait_for(|set| !set.contains(&address)) => {},
                            _ = retry => {},
                        }
                        address
                    });
                }
            }
            tokio::select! {
                _ = &mut refresh => return,
                _ = updates.changed() => {},
                Some(address) = workers.next(), if !workers.is_empty() => {running.remove(&address);}
            }
        }
    }

    async fn connect(
        &self,
        dialer: &impl RelayConnector,
        url: &Url,
        address: SocketAddr,
        events: &mpsc::Sender<Event>,
    ) -> Result<()> {
        let permit = self.dials.acquire().await?;
        let (mut stream, server) = timeout(DIAL_TIMEOUT, dialer.open(url, address)).await??;
        let _registration = match self.register(server) {
            Ok(registration) => registration,
            Err(active) => {
                drop(stream);
                drop(permit);
                active.cancelled().await;
                return Ok(());
            }
        };
        timeout(
            DIAL_TIMEOUT,
            client::handshake(&mut stream, server, &self.identity),
        )
        .await??;
        drop(permit);
        tracing::info!(%url, %address, "connected to DERP");
        let id = rand::random();
        let (sender, outgoing) = mpsc::channel(64);
        events.send(Event::Connected(id, sender)).await?;
        let (incoming, mut packets) = mpsc::channel(64);
        let forward = async {
            while let Some(packet) = packets.recv().await {
                if events
                    .send(Event::Received(id, None, packet))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };
        tokio::select! {
            result = client::drive(stream, incoming, outgoing) => {
                if let Err(error) = result {tracing::debug!(%address, %error, "DERP disconnected");}
            }
            _ = forward => {},
            _ = self.listen(dialer, url, address, server, id, events) => {},
        }
        events.send(Event::Disconnected(id)).await?;
        Ok(())
    }

    async fn listen(
        &self,
        dialer: &impl RelayConnector,
        url: &Url,
        address: SocketAddr,
        server: Key,
        id: BackendId,
        events: &mpsc::Sender<Event>,
    ) {
        let mut slot = rand::thread_rng().gen_range(0..crypto::SLOTS);
        loop {
            let lease = rand::thread_rng().gen_range(25..=40);
            let result = async {
                let permit = self.dials.acquire().await?;
                let stream = timeout(DIAL_TIMEOUT, async {
                    let (mut stream, key) = dialer.open(url, address).await?;
                    ensure!(key == server, "DERP discovery backend changed");
                    client::handshake(&mut stream, key, &self.keys.slots[slot]).await?;
                    Ok::<_, anyhow::Error>(stream)
                }).await??;
                drop(permit);
                let (sender, mut packets) = mpsc::channel(16);
                let (_keep_open, outgoing) = mpsc::channel(1);
                tokio::select! {
                    result = client::drive(stream, sender, outgoing) => result,
                    _ = sleep(Duration::from_secs(lease)) => Ok(()),
                    _ = async {
                        while let Some((source, data)) = packets.recv().await {
                            if data.len() == session::HELLO_SIZE {
                                let _ = events.try_send(Event::Received(id, Some(slot), (source, data)));
                            }
                        }
                    } => Ok(()),
                }
            }.await;
            if let Err(error) = result {
                tracing::debug!(%address, %error, "DERP slot unavailable");
            }
            let delay = rand::thread_rng().gen_range(1000..=5000);
            sleep(Duration::from_millis(delay)).await;
            slot = (slot + rand::thread_rng().gen_range(1..crypto::SLOTS)) % crypto::SLOTS;
        }
    }
}
