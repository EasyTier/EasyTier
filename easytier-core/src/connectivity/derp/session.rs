use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
};

use bytes::BytesMut;
use futures::{sink, stream};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
};

use super::{
    HandshakeRole, Key, OverlayIngress,
    client::{MAX_PACKET, Packet},
    crypto::{ACCEPT, DATA, HELLO, Keys, OFFER, OVERHEAD},
};
use crate::{
    config::PeerId,
    foundation::time::{Duration, Instant, sleep},
    packet::{ZCPacket, ZCPacketType},
    peers::conn::peer_conn::PeerConnId,
    proto::common::TunnelInfo,
    tunnel::{Tunnel, TunnelError, wrapper::TunnelWrapper},
};

type Challenge = [u8; 16];
pub(super) type SlotPacket = (usize, Key, Vec<u8>);
pub(super) const HELLO_SIZE: usize = OVERHEAD + 16;
const OFFER_SIZE: usize = HELLO_SIZE + 16;
const MAX_RESERVATIONS: usize = 64;
const MAX_HANDSHAKES: usize = 4;
const MAX_DATA: usize = MAX_PACKET - OVERHEAD;

struct AdmissionState {
    members: HashSet<Key>,
    pending: usize,
}

pub(super) struct Admission {
    state: Mutex<AdmissionState>,
    handshakes: Arc<Semaphore>,
}

impl Admission {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(AdmissionState {
                members: HashSet::new(),
                pending: 0,
            }),
            handshakes: Arc::new(Semaphore::new(MAX_HANDSHAKES)),
        })
    }

    fn reserve(self: &Arc<Self>, remote: Key) -> Option<Reservation> {
        let mut state = self.state.lock().unwrap();
        if state.pending >= MAX_RESERVATIONS || state.members.contains(&remote) {
            return None;
        }
        state.pending += 1;
        state.members.insert(remote);
        Some(Reservation {
            member: Member {
                admission: self.clone(),
                remote,
                pending: true,
            },
        })
    }
}

struct Member {
    admission: Arc<Admission>,
    remote: Key,
    pending: bool,
}

impl Member {
    fn mark_authenticated(&mut self) {
        if self.pending {
            self.pending = false;
            self.admission.state.lock().unwrap().pending -= 1;
        }
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock().unwrap();
        state.members.remove(&self.remote);
        if self.pending {
            state.pending -= 1;
        }
    }
}

struct Reservation {
    member: Member,
}

struct Offer {
    challenge: Challenge,
    expires: Instant,
    reservation: Reservation,
}

struct Link {
    member: Member,
    sender: mpsc::Sender<ZCPacket>,
    connection: Option<(PeerId, PeerConnId)>,
}

pub(super) struct Session {
    ingress: OverlayIngress,
    keys: Arc<Keys>,
    local: Key,
    sender: mpsc::Sender<Packet>,
    challenges: VecDeque<Challenge>,
    offers: HashMap<Key, Offer>,
    links: HashMap<Key, Link>,
    admission: Arc<Admission>,
    admissions: JoinSet<(Key, anyhow::Result<(PeerId, PeerConnId)>)>,
}

impl Session {
    pub fn new(network: &super::Network, sender: mpsc::Sender<Packet>) -> Self {
        Self {
            ingress: network.ingress.clone(),
            keys: network.keys.clone(),
            local: *network.identity.public_key().as_bytes(),
            sender,
            admission: network.admission.clone(),
            challenges: VecDeque::new(),
            offers: HashMap::new(),
            links: HashMap::new(),
            admissions: JoinSet::new(),
        }
    }

    pub async fn run(
        mut self,
        mut inbox: mpsc::Receiver<Packet>,
        mut hellos: mpsc::Receiver<SlotPacket>,
        slot: watch::Receiver<usize>,
        region: u32,
        mut discovery: watch::Receiver<u32>,
    ) {
        let mut probe = Instant::now();
        let mut reset = Instant::now();
        let mut budget = 0;
        loop {
            let now = Instant::now();
            let active = *discovery.borrow_and_update() == region;
            if now >= reset {
                reset = now + Duration::from_secs(1);
                budget = 32;
                self.links.retain(|_, link| !link.sender.is_closed());
                self.offers.retain(|_, offer| offer.expires > now);
            }
            if !active && self.links.is_empty() && self.offers.is_empty() {
                return;
            }
            if active && now >= probe {
                let alone = self.admission.state.lock().unwrap().members.is_empty();
                probe = now + Duration::from_secs(if alone { 6 } else { 30 });
                self.probe(*slot.borrow());
            }
            tokio::select! {
                changed = discovery.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    self.challenges.clear();
                }
                Some((slot, source, mut packet)) = hellos.recv() => {
                    if active && budget > 0 {
                        budget -= 1;
                        self.hello(slot, source, &mut packet);
                    }
                }
                Some((source, mut packet)) = inbox.recv() => {
                    if packet.first() == Some(&DATA) {
                        self.receive(source, &mut packet);
                    } else if budget > 0 && (active || self.offers.contains_key(&source)) {
                        budget -= 1;
                        self.negotiate(source, &mut packet);
                    }
                }
                Some(result) = self.admissions.join_next() => {
                    if let Ok((source, result)) = result {
                        self.finish_admission(source, result);
                    }
                }
                _ = sleep(reset.saturating_duration_since(now)) => {}
            }
        }
    }

    fn send(&self, kind: u8, destination: Key, data: &[u8]) -> bool {
        let payload = self.keys.seal(kind, &self.local, &destination, data);
        self.sender.try_send((destination, payload)).is_ok()
    }

    fn probe(&mut self, listening: usize) {
        let challenge: Challenge = rand::random();
        self.challenges.push_front(challenge);
        self.challenges.truncate(3);
        for (index, address) in self.keys.addresses.iter().enumerate() {
            if index != listening {
                self.send(HELLO, *address, &challenge);
            }
        }
    }

    fn hello(&mut self, slot: usize, source: Key, packet: &mut [u8]) {
        if source == self.local
            || packet.first() != Some(&HELLO)
            || self.offers.contains_key(&source)
            || self.links.contains_key(&source)
        {
            return;
        }
        let Some(challenge) = self.keys.open(&source, &self.keys.addresses[slot], packet) else {
            return;
        };
        let Some(reservation) = self.admission.reserve(source) else {
            return;
        };
        let reply: Challenge = rand::random();
        if self.send(OFFER, source, &[challenge, &reply].concat()) {
            self.offers.insert(
                source,
                Offer {
                    challenge: reply,
                    expires: Instant::now() + Duration::from_secs(10),
                    reservation,
                },
            );
        }
    }

    fn negotiate(&mut self, source: Key, packet: &mut [u8]) {
        if source == self.local
            || self.links.contains_key(&source)
            || !matches!(packet.len(), HELLO_SIZE | OFFER_SIZE)
        {
            return;
        }
        let kind = packet[0];
        let Some(data) = self.keys.open(&source, &self.local, packet) else {
            return;
        };
        let Reservation { member } = match kind {
            OFFER
                if data.len() == 32
                    && self
                        .challenges
                        .iter()
                        .any(|challenge| challenge == &data[..16]) =>
            {
                let reservation = self
                    .offers
                    .remove(&source)
                    .map(|offer| offer.reservation)
                    .or_else(|| self.admission.reserve(source));
                let Some(reservation) = reservation else {
                    return;
                };
                if !self.send(ACCEPT, source, &data[16..]) {
                    return;
                }
                reservation
            }
            ACCEPT
                if self.offers.get(&source).is_some_and(|offer| {
                    offer.challenge == data && offer.expires > Instant::now()
                }) =>
            {
                self.offers.remove(&source).unwrap().reservation
            }
            _ => return,
        };
        let (input, receiver) = mpsc::channel(32);
        self.links.insert(
            source,
            Link {
                member,
                sender: input,
                connection: None,
            },
        );
        let tunnel = tunnel(
            self.keys.clone(),
            self.local,
            source,
            self.sender.clone(),
            receiver,
        );
        let ingress = self.ingress.clone();
        let role = if self.local < source {
            HandshakeRole::Initiator
        } else {
            HandshakeRole::Responder
        };
        let admission = self.admission.clone();
        self.admissions.spawn(async move {
            let _permit = admission.handshakes.clone().acquire_owned().await.unwrap();
            let result = ingress.admit(tunnel, role).await;
            (source, result)
        });
    }

    fn finish_admission(&mut self, source: Key, result: anyhow::Result<(PeerId, PeerConnId)>) {
        match result {
            Ok((peer, conn)) => {
                let link = self.links.get_mut(&source).unwrap();
                link.member.mark_authenticated();
                link.connection = Some((peer, conn));
            }
            Err(error) => {
                self.links.remove(&source);
                tracing::debug!(%error, "DERP peer admission failed");
            }
        }
    }

    fn receive(&self, source: Key, packet: &mut [u8]) {
        let Some(link) = self.links.get(&source) else {
            return;
        };
        if let Some(payload) = self.keys.open(&source, &self.local, packet) {
            let packet = ZCPacket::new_from_buf(BytesMut::from(payload), ZCPacketType::DummyTunnel);
            if packet.peer_manager_header().is_some() {
                let _ = link.sender.try_send(packet);
            }
        }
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
            let payload = keys.seal(DATA, &local, &remote, data);
            sender
                .send((remote, payload))
                .await
                .map_err(|_| TunnelError::Shutdown)?;
            Ok((keys, sender))
        },
    );
    Box::new(TunnelWrapper::new(reader, writer, Some(info)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn derp_authenticated_members_do_not_consume_reservation_budget() {
        let device = super::super::tests::device(1).await;
        let admission = &device.network.admission;
        let mut authenticated = Vec::new();
        for index in 0..=MAX_RESERVATIONS {
            let reservation = admission.reserve([index as u8; 32]).unwrap();
            let mut member = reservation.member;
            member.mark_authenticated();
            authenticated.push(member);
        }
        assert_eq!(authenticated.len(), 65);

        let mut pending = Vec::new();
        for index in 0..MAX_RESERVATIONS {
            pending.push(admission.reserve([100 + index as u8; 32]).unwrap());
        }
        assert!(admission.reserve([255; 32]).is_none());
        assert_eq!(admission.handshakes.available_permits(), MAX_HANDSHAKES);
        drop(pending.pop());
        assert!(admission.reserve([255; 32]).is_some());
        drop((authenticated, pending));
        device.stop().await;
    }

    #[tokio::test]
    async fn derp_limits_only_active_handshakes_to_four() {
        let device = super::super::tests::device(1).await;
        let network = &device.network;
        let admission = &network.admission;
        let (sender, mut sent) = mpsc::channel(16);
        let mut session = Session::new(network, sender);
        for index in 0..6 {
            let source = [100 + index as u8; 32];
            let challenge = [index as u8; 16];
            session.challenges.push_back(challenge);
            let mut offer = network.keys.seal(
                OFFER,
                &source,
                &session.local,
                &[challenge, challenge].concat(),
            );
            session.negotiate(source, &mut offer);
            assert_eq!(sent.try_recv().unwrap().1[0], ACCEPT);
        }
        assert_eq!(session.admissions.len(), 6);
        while admission.handshakes.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(session.admissions.len(), 6);
        assert_eq!(session.links.len(), 6);
        drop(session);
        device.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn derp_failed_admission_releases_link_and_reservation() {
        let device = super::super::tests::device(1).await;
        let network = &device.network;
        let admission = &network.admission;
        let (sender, _sent) = mpsc::channel(16);
        let mut session = Session::new(network, sender);
        let source = [200; 32];
        let challenge = [7; 16];
        session.challenges.push_back(challenge);
        let mut offer = network.keys.seal(
            OFFER,
            &source,
            &session.local,
            &[challenge, challenge].concat(),
        );
        session.negotiate(source, &mut offer);
        assert!(session.links.contains_key(&source));
        while admission.handshakes.available_permits() != MAX_HANDSHAKES - 1 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(15)).await;
        let (source, result) = session.admissions.join_next().await.unwrap().unwrap();
        assert!(result.is_err());
        session.finish_admission(source, result);
        assert!(!session.links.contains_key(&source));
        assert!(admission.reserve(source).is_some());
        drop(session);
        device.stop().await;
    }

    #[tokio::test]
    async fn derp_reserves_capacity_before_offering_or_accepting_across_regions() {
        let device = super::super::tests::device(1).await;
        let network = &device.network;
        let (sender, mut sent) = mpsc::channel(16);
        let mut session = Session::new(network, sender);
        let source = [200; 32];
        let challenge = [7; 16];
        session.challenges.push_back(challenge);
        let hello = network
            .keys
            .seal(HELLO, &source, &network.keys.addresses[0], &challenge);
        let offer = network.keys.seal(OFFER, &source, &session.local, &[7; 32]);
        let mut expect_silence = || {
            session.hello(0, source, &mut hello.clone());
            session.negotiate(source, &mut offer.clone());
            assert!(sent.try_recv().is_err());
            assert!(session.links.is_empty() && session.offers.is_empty());
        };
        let admission = &network.admission;
        let pending: Vec<_> = (0..MAX_RESERVATIONS)
            .map(|index| admission.reserve([index as u8; 32]).unwrap())
            .collect();
        expect_silence();
        assert!(admission.reserve([0; 32]).is_none());
        drop(pending);
        session.hello(0, source, &mut hello.clone());
        assert_eq!(sent.try_recv().unwrap().1[0], OFFER);
        assert!(admission.reserve(source).is_none());
        session.negotiate(source, &mut offer.clone());
        assert_eq!(sent.try_recv().unwrap().1[0], ACCEPT);
        assert_eq!(session.links.len(), 1);
        assert!(session.offers.is_empty());
        assert!(admission.reserve(source).is_none());
        drop(session);
        assert!(admission.reserve(source).is_some());
        device.stop().await;
    }
}
