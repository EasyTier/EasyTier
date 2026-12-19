mod client;
mod crypto;
mod map;
mod session;
#[cfg(test)]
mod tests;

use std::{collections::HashSet, sync::Arc};

use anyhow::{Context, Result};
use crypto_box::SecretKey;
use futures::{StreamExt, stream::FuturesUnordered};
use rand::{Rng, rngs::OsRng};
use tokio::sync::{mpsc, watch};
use url::Url;

use crate::{
    foundation::time::{Duration, Instant, sleep, timeout},
    host::dns::DnsResolver,
    peers::overlay::{HandshakeRole, OverlayAdapter, OverlayIngress, OverlayPeer},
    socket::tcp::{TcpBindOptions, VirtualTcpSocketFactory},
};
use client::{Dialer, RelayConnector};
use crypto::Keys;
use map::Region;

type Key = [u8; 32];

fn region_window() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 75
}

pub type DerpPeer<H> = OverlayPeer<DerpAdapter<Dialer<H>>>;

pub struct DerpAdapter<Connector> {
    dialer: Connector,
    map_url: Option<Url>,
    keys: Arc<Keys>,
}

impl<H: VirtualTcpSocketFactory> DerpAdapter<Dialer<H>> {
    pub async fn new(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        bind: TcpBindOptions,
        map_url: Option<Url>,
        name: String,
        secret: String,
    ) -> Result<Self> {
        #[cfg(target_arch = "wasm32")]
        let keys = Keys::derive(&name, &secret)?;
        #[cfg(not(target_arch = "wasm32"))]
        let keys = tokio::task::spawn_blocking(move || Keys::derive(&name, &secret)).await??;
        Ok(Self {
            dialer: Dialer { host, dns, bind },
            map_url,
            keys: Arc::new(keys),
        })
    }
}

#[async_trait::async_trait]
impl<Connector: RelayConnector> OverlayAdapter for DerpAdapter<Connector> {
    async fn run(&self, ingress: OverlayIngress) -> Result<()> {
        let url = self.map_url.clone();
        let keys = self.keys.clone();
        let dialer = &self.dialer;
        let initial = if url.is_none() {
            map::parse(map::BUILTIN, &keys)?
        } else {
            Vec::new()
        };
        let url = url.unwrap_or(Url::parse(map::DEFAULT_URL)?);
        let (updates, mut maps) = watch::channel(initial);
        let refresh = async {
            loop {
                let result = dialer
                    .fetch_map(&url)
                    .await
                    .and_then(|bytes| map::parse(&bytes, &keys));
                let delay = match result {
                    Ok(regions) => {
                        updates.send_if_modified(|previous| {
                            if *previous == regions {
                                return false;
                            }
                            *previous = regions;
                            true
                        });
                        3600
                    }
                    Err(error) => {
                        tracing::warn!(%error, "DERP map refresh failed, retaining last valid map");
                        300
                    }
                };
                sleep(Duration::from_secs(delay)).await;
            }
        };
        let network = Network::new(ingress, keys.clone());
        let connect = connect(dialer, &network, &mut maps);
        tokio::select! { result = connect => result, _ = refresh => Ok(()) }
    }
}

struct Network {
    identity: SecretKey,
    ingress: OverlayIngress,
    keys: Arc<Keys>,
    admission: Arc<session::Admission>,
}

impl Network {
    fn new(ingress: OverlayIngress, keys: Arc<Keys>) -> Self {
        Self {
            identity: SecretKey::generate(&mut OsRng),
            ingress,
            keys,
            admission: session::Admission::new(),
        }
    }
}

struct Rotation {
    window: u64,
    index: usize,
    selected: Option<u32>,
    failures: u32,
    retry: Instant,
}

impl Rotation {
    fn new(window: u64) -> Self {
        Self {
            window,
            index: 0,
            selected: None,
            failures: 0,
            retry: Instant::now(),
        }
    }

    fn target(&mut self, regions: &[Region], window: u64) -> Option<Region> {
        self.selected = None;
        if regions.is_empty() {
            return None;
        }
        if window != self.window {
            self.window = window;
            self.index = (window % regions.len() as u64) as usize;
            self.failures = 0;
            self.retry =
                Instant::now() + Duration::from_millis(rand::thread_rng().gen_range(500..=2500));
        }
        if Instant::now() < self.retry {
            return None;
        }
        let mut region = regions[self.index % regions.len()].clone();
        let cycle = self.window / regions.len() as u64;
        let first = (cycle % region.nodes.len() as u64) as usize;
        region.nodes.rotate_left(first);
        self.selected = Some(region.id);
        Some(region)
    }

    fn failed(&mut self, region: u32) {
        if self.selected != Some(region) {
            return;
        }
        self.failures = (self.failures + 1).min(6);
        self.index += 1;
        let delay = rand::thread_rng().gen_range(500..=1000) * (1 << self.failures);
        self.retry = Instant::now() + Duration::from_millis(delay);
    }
}

async fn connect<Connector: RelayConnector>(
    dialer: &Connector,
    network: &Network,
    maps: &mut watch::Receiver<Vec<Region>>,
) -> Result<()> {
    let (discovery, _) = watch::channel(0);
    let mut running = HashSet::new();
    let mut sessions = FuturesUnordered::new();
    let mut rotation = Rotation::new(region_window());
    loop {
        let target = rotation.target(&maps.borrow_and_update(), region_window());
        if let Some(region) = target {
            let id = region.id;
            if *discovery.borrow() != id {
                discovery.send_replace(id);
            }
            if running.insert(id) {
                let session =
                    serve_region(dialer, region, network, maps.clone(), discovery.subscribe());
                sessions.push(async move { (id, session.await) });
            }
        }
        tokio::select! {
            Some((id, result)) = sessions.next(), if !sessions.is_empty() => {
                running.remove(&id);
                if let Err(error) = result {
                    tracing::warn!(%error, region = id, "DERP connection failed");
                    rotation.failed(id);
                }
            }
            changed = maps.changed() => changed?,
            _ = sleep(Duration::from_secs(1)) => {}
        }
    }
}

async fn serve_region<Connector: RelayConnector>(
    dialer: &Connector,
    region: Region,
    network: &Network,
    mut maps: watch::Receiver<Vec<Region>>,
    mut discovery: watch::Receiver<u32>,
) -> Result<()> {
    let mut last_error = None;
    for url in &region.nodes {
        let removed = maps.wait_for(|regions| {
            !regions
                .iter()
                .any(|entry| entry.id == region.id && entry.nodes.contains(url))
        });
        tokio::pin!(removed);
        let connection = tokio::select! {
            biased;
            _ = &mut removed => return Ok(()),
            _ = discovery.wait_for(|selected| *selected != region.id) => return Ok(()),
            result = dialer.connect(url, &network.identity) => result,
        };
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        tracing::info!(region = region.id, "connected to DERP");
        let (incoming, inbox) = mpsc::channel(64);
        let (sender, outgoing) = mpsc::channel(64);
        let (slots, hellos) = mpsc::channel(16);
        let (selected, slot) = watch::channel(rand::thread_rng().gen_range(0..crypto::SLOTS));
        let session = session::Session::new(network, sender);
        let active = discovery.clone();
        let discovery_listener = async {
            loop {
                if discovery
                    .wait_for(|selected| *selected == region.id)
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::select! {
                    _ = listen(dialer, url, &network.keys, slots.clone(), selected.clone()) => return,
                    _ = discovery.changed() => {}
                }
            }
        };
        tokio::select! {
            _ = removed => return Ok(()),
            result = client::drive(stream, incoming, outgoing) => return result,
            _ = discovery_listener => return Ok(()),
            _ = session.run(inbox, hellos, slot, region.id, active) => return Ok(()),
        }
    }
    Err(last_error.context("empty DERP region")?)
}

async fn listen<Connector: RelayConnector>(
    dialer: &Connector,
    url: &Url,
    keys: &Keys,
    slots: mpsc::Sender<session::SlotPacket>,
    selected: watch::Sender<usize>,
) {
    loop {
        let slot = *selected.borrow();
        let lease = rand::thread_rng().gen_range(25..=40);
        let result = timeout(Duration::from_secs(lease), async {
            let stream = dialer.connect(url, &keys.slots[slot]).await?;
            let (sender, mut packets) = mpsc::channel(8);
            let (_keep_open, outgoing) = mpsc::channel(1);
            tokio::select! {
                result = client::drive(stream, sender, outgoing) => result,
                _ = async {
                    while let Some((source, data)) = packets.recv().await {
                        if data.len() == session::HELLO_SIZE {
                            let _ = slots.try_send((slot, source, data));
                        }
                    }
                } => Ok(())
            }
        })
        .await;
        if let Ok(Err(error)) = result {
            tracing::debug!(%error, "DERP slot unavailable, reselecting");
        }
        let delay = rand::thread_rng().gen_range(1000..=5000);
        sleep(Duration::from_millis(delay)).await;
        selected
            .send_replace((slot + rand::thread_rng().gen_range(1..crypto::SLOTS)) % crypto::SLOTS);
    }
}
