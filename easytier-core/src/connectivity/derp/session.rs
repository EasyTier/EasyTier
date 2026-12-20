use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use bytes::BytesMut;
use futures::{sink, stream};
use rand::Rng;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};

#[cfg(test)]
mod tests;

use super::{
    HandshakeRole, Key, OverlayIngress,
    client::{MAX_PACKET, Packet},
    crypto::{ACCEPT, CHECK, CLOSE, DATA, HELLO, Keys, OFFER, OVERHEAD},
};
use crate::{
    config::PeerId,
    foundation::time::{Duration, Instant, interval},
    packet::{PacketType, ZCPacket, ZCPacketType},
    peers::conn::peer_conn::PeerConnId,
    proto::common::TunnelInfo,
    tunnel::{Tunnel, TunnelError, wrapper::TunnelWrapper},
};

type Challenge = [u8; 16];
type Connection = (PeerId, PeerConnId);
pub(super) type BackendId = u64;
pub(super) const HELLO_SIZE: usize = OVERHEAD + 16;
const OFFER_SIZE: usize = HELLO_SIZE + 16;
const MAX_RESERVATIONS: usize = 64;
const MAX_HANDSHAKES: usize = 4;
const MAX_DATA: usize = MAX_PACKET - OVERHEAD - 16;
const MSG1_TIMEOUT: Duration = Duration::from_secs(2);
const OFFER_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) enum Event {
    Connected(BackendId, mpsc::Sender<Packet>),
    Received(BackendId, Option<usize>, Packet),
    Disconnected(BackendId),
}

struct Backend {
    sender: mpsc::Sender<Packet>,
    challenges: VecDeque<(Challenge, Instant)>,
    probe: Instant,
    budget: usize,
}

impl Backend {
    fn new(sender: mpsc::Sender<Packet>) -> Self {
        Self {
            sender,
            challenges: VecDeque::new(),
            probe: Instant::now(),
            budget: 32,
        }
    }
}

enum Phase {
    Offered(Instant),
    Accepted(Instant, OwnedSemaphorePermit),
    Handshaking(mpsc::Sender<ZCPacket>),
    Live(mpsc::Sender<ZCPacket>),
}

struct Neighbor {
    backend: BackendId,
    generation: Challenge,
    phase: Phase,
}

pub(super) struct Session {
    ingress: OverlayIngress,
    keys: Arc<Keys>,
    local: Key,
    backends: HashMap<BackendId, Backend>,
    neighbors: HashMap<Key, Neighbor>,
    permits: Arc<Semaphore>,
    admissions: JoinSet<(Key, Challenge, anyhow::Result<Connection>)>,
}

impl Session {
    pub fn new(network: &super::Network) -> Self {
        Self {
            ingress: network.ingress.clone(),
            keys: network.keys.clone(),
            local: *network.identity.public_key().as_bytes(),
            backends: HashMap::new(),
            neighbors: HashMap::new(),
            permits: Arc::new(Semaphore::new(MAX_HANDSHAKES)),
            admissions: JoinSet::new(),
        }
    }

    pub async fn run(mut self, mut events: mpsc::Receiver<Event>) {
        let mut ticks = interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                event = events.recv() => match event {
                    Some(Event::Connected(id, sender)) => {
                        self.backends.insert(id, Backend::new(sender));
                        self.probe(id);
                    }
                    Some(Event::Received(id, slot, (source, mut packet))) => self.receive(id, slot, source, &mut packet),
                    Some(Event::Disconnected(id)) => self.disconnect(id),
                    None => break,
                },
                Some(result) = self.admissions.join_next() => {
                    let (remote, generation, result) = result.expect("DERP admission task panicked");
                    self.finish(remote, generation, result);
                }
                _ = ticks.tick() => self.tick(),
            }
        }
    }

    fn disconnect(&mut self, id: BackendId) {
        self.backends.remove(&id);
        let affected: Vec<_> = self
            .neighbors
            .iter()
            .filter_map(|(key, neighbor)| (neighbor.backend == id).then_some(*key))
            .collect();
        for remote in affected {
            self.close(remote, false);
        }
        for backend in self.backends.values_mut() {
            backend.probe = Instant::now();
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        let closed: Vec<_> = self
            .backends
            .iter()
            .filter_map(|(id, backend)| backend.sender.is_closed().then_some(*id))
            .collect();
        for id in closed {
            self.disconnect(id);
        }
        let mut probes = Vec::new();
        for (&id, backend) in &mut self.backends {
            backend.budget = 32;
            if now >= backend.probe {
                probes.push(id);
            }
        }
        let mut expired = Vec::new();
        for (&remote, neighbor) in &mut self.neighbors {
            match &neighbor.phase {
                Phase::Offered(deadline) | Phase::Accepted(deadline, _) if *deadline <= now => {
                    expired.push(remote)
                }
                Phase::Live(input) if input.is_closed() => expired.push(remote),
                _ => {}
            }
        }
        for remote in expired {
            self.close(remote, true);
        }
        for id in probes {
            self.probe(id);
        }
    }

    fn send(&self, id: BackendId, kind: u8, destination: Key, data: &[u8]) -> bool {
        let Some(backend) = self.backends.get(&id) else {
            return false;
        };
        let payload = self.keys.seal(kind, &self.local, &destination, data);
        backend.sender.try_send((destination, payload)).is_ok()
    }

    fn probe(&mut self, id: BackendId) {
        let challenge: Challenge = rand::random();
        let backend = self.backends.get_mut(&id).unwrap();
        backend.probe = Instant::now() + Duration::from_secs(rand::thread_rng().gen_range(5..=8));
        backend
            .challenges
            .push_front((challenge, Instant::now() + OFFER_TIMEOUT));
        backend.challenges.truncate(3);
        for &address in &self.keys.addresses {
            self.send(id, HELLO, address, &challenge);
        }
    }

    fn reserve(&mut self, _remote: Key) -> bool {
        if self
            .neighbors
            .values()
            .filter(|neighbor| !matches!(neighbor.phase, Phase::Live(..)))
            .count()
            < MAX_RESERVATIONS
        {
            return true;
        }
        false
    }

    fn receive(&mut self, id: BackendId, slot: Option<usize>, remote: Key, packet: &mut [u8]) {
        if remote == self.local || packet.is_empty() {
            return;
        }
        let Some(backend) = self.backends.get_mut(&id) else {
            return;
        };
        let kind = packet[0];
        if slot.is_some() != (kind == HELLO) {
            return;
        }
        if kind != DATA {
            if backend.budget == 0 || !matches!(packet.len(), HELLO_SIZE | OFFER_SIZE) {
                return;
            }
            backend.budget -= 1;
        }
        let destination = slot.map_or(&self.local, |index| &self.keys.addresses[index]);
        let Some(data) = self.keys.open(&remote, destination, packet) else {
            return;
        };
        let Some((first, rest)) = data.split_first_chunk::<16>() else {
            return;
        };
        let now = Instant::now();
        match kind {
            HELLO if rest.is_empty() => {
                if let Some(neighbor) = self.neighbors.get(&remote) {
                    if matches!(neighbor.phase, Phase::Live(..)) {
                        self.send(id, CHECK, remote, &neighbor.generation);
                    }
                    return;
                }
                if !self.reserve(remote) {
                    return;
                }
                let generation: Challenge = rand::random();
                if self.send(id, OFFER, remote, &[&first[..], &generation].concat()) {
                    self.neighbors.insert(
                        remote,
                        Neighbor {
                            backend: id,
                            generation,
                            phase: Phase::Offered(now + OFFER_TIMEOUT),
                        },
                    );
                }
            }
            OFFER
                if rest.len() == 16
                    && backend
                        .challenges
                        .iter()
                        .any(|(challenge, expiry)| challenge == first && *expiry > now) =>
            {
                if let Some(neighbor) = self.neighbors.get(&remote) {
                    if !matches!(neighbor.phase, Phase::Offered(_)) || self.local < remote {
                        return;
                    }
                    self.neighbors.remove(&remote);
                } else if !self.reserve(remote) {
                    return;
                }
                let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                    return;
                };
                let generation: Challenge = rand::random();
                self.neighbors.insert(
                    remote,
                    Neighbor {
                        backend: id,
                        generation,
                        phase: Phase::Accepted(now + MSG1_TIMEOUT, permit),
                    },
                );
                if !self.send(id, ACCEPT, remote, &[rest, &generation].concat()) {
                    self.neighbors.remove(&remote);
                }
            }
            ACCEPT if rest.len() == 16 => {
                let Some(neighbor) = self.neighbors.get(&remote) else {
                    return;
                };
                if neighbor.backend != id
                    || neighbor.generation != *first
                    || !matches!(neighbor.phase, Phase::Offered(deadline) if deadline > now)
                {
                    return;
                }
                self.neighbors.remove(&remote);
                let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                    self.send(id, CLOSE, remote, rest);
                    return;
                };
                self.start(id, remote, rest.try_into().unwrap(), permit, None);
            }
            CHECK
                if rest.is_empty()
                    && self
                        .neighbors
                        .get(&remote)
                        .is_none_or(|neighbor| neighbor.generation != *first) =>
            {
                self.send(id, CLOSE, remote, first);
            }
            CLOSE
                if rest.is_empty()
                    && self
                        .neighbors
                        .get(&remote)
                        .is_some_and(|neighbor| neighbor.generation == *first) =>
            {
                let retry = now + Duration::from_millis(rand::thread_rng().gen_range(500..=2000));
                backend.probe = backend.probe.min(retry);
                self.close(remote, false);
            }
            DATA => {
                let Some(neighbor) = self.neighbors.get(&remote) else {
                    return;
                };
                if neighbor.backend != id || neighbor.generation != *first {
                    return;
                }
                let packet =
                    ZCPacket::new_from_buf(BytesMut::from(rest), ZCPacketType::DummyTunnel);
                let Some(header) = packet.peer_manager_header() else {
                    return;
                };
                match &neighbor.phase {
                    Phase::Accepted(deadline, _)
                        if now < *deadline
                            && header.packet_type == PacketType::NoiseHandshakeMsg1 as u8 =>
                    {
                        let Phase::Accepted(_, permit) =
                            self.neighbors.remove(&remote).unwrap().phase
                        else {
                            unreachable!()
                        };
                        self.start(id, remote, *first, permit, Some(packet));
                    }
                    Phase::Handshaking(input) | Phase::Live(input) => {
                        let _ = input.try_send(packet);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn start(
        &mut self,
        id: BackendId,
        remote: Key,
        generation: Challenge,
        permit: OwnedSemaphorePermit,
        first: Option<ZCPacket>,
    ) {
        let (input, receiver) = mpsc::channel(32);
        let role = if let Some(packet) = first {
            input.try_send(packet).unwrap();
            HandshakeRole::Responder
        } else {
            HandshakeRole::Initiator
        };
        self.neighbors.insert(
            remote,
            Neighbor {
                backend: id,
                generation,
                phase: Phase::Handshaking(input),
            },
        );
        let tunnel = tunnel(
            self.keys.clone(),
            self.local,
            remote,
            generation,
            self.backends[&id].sender.clone(),
            receiver,
        );
        let ingress = self.ingress.clone();
        self.admissions.spawn(async move {
            let _permit = permit;
            (remote, generation, ingress.admit(tunnel, role).await)
        });
    }

    fn finish(&mut self, remote: Key, generation: Challenge, result: anyhow::Result<Connection>) {
        if let Some(neighbor) = self.neighbors.get_mut(&remote)
            && neighbor.generation == generation
            && let Phase::Handshaking(input) = &neighbor.phase
        {
            if result.is_ok() {
                neighbor.phase = Phase::Live(input.clone());
                return;
            }
            let id = neighbor.backend;
            self.neighbors.remove(&remote);
            self.send(id, CLOSE, remote, &generation);
        }
        if let Err(error) = result {
            tracing::debug!(%error, "DERP peer admission failed");
        }
    }

    fn close(&mut self, remote: Key, notify: bool) {
        let Some(neighbor) = self.neighbors.get(&remote) else {
            return;
        };
        if notify && !matches!(neighbor.phase, Phase::Offered(_)) {
            self.send(neighbor.backend, CLOSE, remote, &neighbor.generation);
        }
        if matches!(neighbor.phase, Phase::Handshaking(_)) {
            return;
        }
        self.neighbors.remove(&remote);
    }
}

fn address(key: &Key) -> url::Url {
    use std::fmt::Write;
    let mut address = String::from("derp://");
    for byte in key {
        write!(address, "{byte:02x}").unwrap();
    }
    address.parse().expect("hex DERP address")
}

fn tunnel(
    keys: Arc<Keys>,
    local: Key,
    remote: Key,
    generation: Challenge,
    sender: mpsc::Sender<Packet>,
    receiver: mpsc::Receiver<ZCPacket>,
) -> Box<dyn Tunnel> {
    let info = TunnelInfo {
        tunnel_type: "derp".to_owned(),
        local_addr: Some(address(&local).into()),
        remote_addr: Some(address(&remote).into()),
        resolved_remote_addr: None,
    };
    let reader = stream::unfold(receiver, |mut input| async move {
        input.recv().await.map(|packet| (Ok(packet), input))
    });
    let writer = sink::unfold(
        (keys, sender),
        move |(keys, sender), packet: ZCPacket| async move {
            let data = packet.tunnel_payload();
            if data.len() > MAX_DATA {
                return Err(TunnelError::ExceedMaxPacketSize(MAX_DATA, data.len()));
            }
            let payload = keys.seal(DATA, &local, &remote, &[&generation[..], data].concat());
            sender
                .send((remote, payload))
                .await
                .map_err(|_| TunnelError::Shutdown)?;
            Ok((keys, sender))
        },
    );
    Box::new(TunnelWrapper::new(reader, writer, Some(info)))
}
