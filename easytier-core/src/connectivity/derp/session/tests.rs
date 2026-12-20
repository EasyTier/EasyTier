use super::*;
use crate::{
    connectivity::derp::tests::{Device, device},
    foundation::time::timeout,
};

fn session(node: &Device, capacity: usize) -> (Session, mpsc::Receiver<Packet>) {
    let (sender, outgoing) = mpsc::channel(capacity);
    let mut session = Session::new(&node.network);
    session.backends.insert(1, Backend::new(sender));
    (session, outgoing)
}

fn deliver(session: &mut Session, remote: Key, kind: u8, data: &[u8]) {
    let slot = (kind == HELLO).then_some(0);
    let destination = slot.map_or(&session.local, |index| &session.keys.addresses[index]);
    let mut packet = session.keys.seal(kind, &remote, destination, data);
    session.receive(1, slot, remote, &mut packet);
}

fn live(_connection: Connection) -> (Neighbor, mpsc::Receiver<ZCPacket>) {
    let (sender, receiver) = mpsc::channel(1);
    (
        Neighbor {
            backend: 1,
            generation: rand::random(),
            phase: Phase::Live(sender),
        },
        receiver,
    )
}

#[tokio::test]
async fn authenticated_neighbors_do_not_consume_reservations() {
    let node = device(1).await;
    let (mut session, _outgoing) = session(&node, 128);
    for index in 0..65 {
        let (neighbor, _input) = live((42, uuid::Uuid::new_v4()));
        session.neighbors.insert([index; 32], neighbor);
    }
    for index in 100..164 {
        session.backends.get_mut(&1).unwrap().budget = 32;
        deliver(&mut session, [index; 32], HELLO, &[1; 16]);
    }
    assert_eq!(session.neighbors.len(), 65 + MAX_RESERVATIONS);
    assert!(!session.reserve([250; 32]));
    session.close([100; 32], false);
    assert!(session.reserve([250; 32]));
    node.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stalled_offers_cannot_queue_a_healthy_ninth_handshake() {
    let node = device(1).await;
    let other = device(2).await;
    let (mut local, mut sent) = session(&node, 64);
    let (mut remote, mut replies) = session(&other, 64);
    local.probe(1);
    let challenge = local.backends[&1].challenges[0].0;
    for index in 0..8 {
        deliver(
            &mut local,
            [index; 32],
            OFFER,
            &[challenge, [index; 16]].concat(),
        );
    }
    assert_eq!(local.neighbors.len(), MAX_HANDSHAKES);
    assert_eq!(local.permits.available_permits(), 0);
    assert!(local.admissions.is_empty());
    let mut accepted = 0;
    let mut slots = 0;
    while let Ok((destination, packet)) = sent.try_recv() {
        if packet[0] == HELLO {
            assert!(local.keys.addresses.contains(&destination));
            slots += 1;
        } else {
            assert_eq!(packet[0], ACCEPT);
            accepted += 1;
        }
    }
    assert_eq!(slots, super::super::crypto::SLOTS);
    assert_eq!(accepted, MAX_HANDSHAKES);
    tokio::time::advance(MSG1_TIMEOUT).await;
    local.tick();
    assert_eq!(local.permits.available_permits(), MAX_HANDSHAKES);
    assert!(local.neighbors.is_empty());
    deliver(&mut remote, local.local, HELLO, &challenge);
    let (_, mut offer) = replies.try_recv().unwrap();
    local.receive(1, None, remote.local, &mut offer);
    let (left, right) = (local.local, remote.local);
    let started = Instant::now();
    timeout(Duration::from_secs(5), async {
        while !matches!(local.neighbors[&right].phase, Phase::Live(..)) || !matches!(remote.neighbors[&left].phase, Phase::Live(..)) {
            tokio::select! {
                Some((destination, mut packet)) = sent.recv() => {
                    if destination == right {remote.receive(1, None, left, &mut packet);}
                }
                Some((_, mut packet)) = replies.recv() => local.receive(1, None, right, &mut packet),
                Some(result) = local.admissions.join_next() => {
                    let (key, generation, result) = result.unwrap();
                    local.finish(key, generation, result);
                }
                Some(result) = remote.admissions.join_next() => {
                    let (key, generation, result) = result.unwrap();
                    remote.finish(key, generation, result);
                }
            }
        }
    }).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(local.permits.available_permits(), MAX_HANDSHAKES);
    node.stop().await;
    other.stop().await;
}

#[tokio::test]
async fn crossed_offers_reject_self_stale_data_and_stale_close() {
    let node = device(1).await;
    let (mut local, _outgoing) = session(&node, 64);
    let own = local.local;
    deliver(&mut local, own, HELLO, &[3; 16]);
    assert!(local.neighbors.is_empty());
    local.probe(1);
    let challenge = local.backends[&1].challenges[0].0;
    for remote in [[0; 32], [255; 32]] {
        deliver(&mut local, remote, HELLO, &[3; 16]);
        let old = local.neighbors[&remote].generation;
        deliver(&mut local, remote, OFFER, &[challenge, [4; 16]].concat());
        let current = local.neighbors[&remote].generation;
        if remote < own {
            assert_ne!(old, current);
            assert!(matches!(
                local.neighbors[&remote].phase,
                Phase::Accepted(..)
            ));
            let mut packet = ZCPacket::new_with_payload(&[0; 64]);
            packet.fill_peer_manager_hdr(1, 2, PacketType::NoiseHandshakeMsg1 as u8);
            deliver(
                &mut local,
                remote,
                DATA,
                &[&old[..], packet.tunnel_payload()].concat(),
            );
            deliver(&mut local, remote, CLOSE, &old);
            deliver(&mut local, remote, ACCEPT, &[old, [5; 16]].concat());
            assert!(local.admissions.is_empty());
            assert_eq!(local.neighbors[&remote].generation, current);
            deliver(&mut local, remote, CLOSE, &current);
            assert!(!local.neighbors.contains_key(&remote));
        } else {
            assert_eq!(old, current);
            assert!(matches!(local.neighbors[&remote].phase, Phase::Offered(_)));
        }
    }
    node.stop().await;
}
