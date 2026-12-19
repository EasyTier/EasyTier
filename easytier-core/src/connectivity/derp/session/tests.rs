use super::*;
use crate::{
    connectivity::derp::tests::{Device, device},
    foundation::time::{sleep, timeout},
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

fn live(connection: Connection) -> (Neighbor, mpsc::Receiver<ZCPacket>) {
    let (sender, receiver) = mpsc::channel(1);
    (
        Neighbor {
            backend: 1,
            generation: rand::random(),
            phase: Phase::Live(sender, connection),
            path: None,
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

#[tokio::test(start_paused = true)]
async fn busy_initiator_declines_and_cancelled_admission_cannot_commit_late() {
    let node = device(1).await;
    let (mut local, mut sent) = session(&node, 64);
    let remote = [1; 32];
    let busy = local.permits.clone().try_acquire_many_owned(4).unwrap();
    deliver(&mut local, remote, HELLO, &[1; 16]);
    let offered = local.neighbors[&remote].generation;
    deliver(&mut local, remote, ACCEPT, &[offered, [2; 16]].concat());
    assert!(local.neighbors.is_empty());
    assert_eq!(sent.try_recv().unwrap().1[0], OFFER);
    assert_eq!(sent.try_recv().unwrap().1[0], CLOSE);
    drop(busy);
    for cancel in [false, true] {
        deliver(&mut local, remote, HELLO, &[3; 16]);
        let offer = local.neighbors[&remote].generation;
        deliver(&mut local, remote, ACCEPT, &[offer, [4; 16]].concat());
        assert_eq!(local.admissions.len(), 1);
        if cancel {
            local.disconnect(1);
        }
        let (key, generation, result) = local.admissions.join_next().await.unwrap().unwrap();
        assert!(result.is_err());
        local.tick();
        assert!(local.neighbors.contains_key(&key));
        local.finish(key, generation, result);
        assert!(local.neighbors.is_empty());
        assert_eq!(local.permits.available_permits(), MAX_HANDSHAKES);
    }
    node.stop().await;
}

#[tokio::test]
async fn late_success_retires_only_its_exact_connection_and_lost_close_is_repaired() {
    let node = device(1).await;
    let other = device(2).await;
    let old = node.connect_overlay(&other).await;
    let new = node.connect_overlay(&other).await;
    let (mut local, mut sent) = session(&node, 64);
    let (mut remote, mut replies) = session(&other, 64);
    let (neighbor, _input) = live(new);
    local.neighbors.insert(remote.local, neighbor);
    local.finish(remote.local, [0; 16], Ok(old));
    assert!(local.neighbors.contains_key(&remote.local));
    assert!(!local.ingress.retire((old.0, uuid::Uuid::new_v4())));
    deliver(&mut local, remote.local, HELLO, &[3; 16]);
    let (_, mut check) = sent.try_recv().unwrap();
    assert_eq!(check[0], CHECK);
    remote.receive(1, None, local.local, &mut check);
    let (_, mut close) = replies.try_recv().unwrap();
    assert_eq!(close[0], CLOSE);
    local.receive(1, None, remote.local, &mut close);
    assert!(!local.neighbors.contains_key(&remote.local));
    timeout(Duration::from_secs(2), async {
        while node.overlay.neighbors().await.len() != 1 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    node.stop().await;
    other.stop().await;
}

#[tokio::test(start_paused = true)]
async fn sustained_pressure_requires_stable_direct_path_and_sustained_recovery() {
    let node = device(1).await;
    let other = device(2).await;
    let retained = device(3).await;
    let (mut local, mut sent) = session(&node, 4);
    let (redundant, _input) = live(node.connect_overlay(&other).await);
    let (required, _retained_input) = live(node.connect_overlay(&retained).await);
    let key = [2; 32];
    local.neighbors.insert(key, redundant);
    local.neighbors.insert([3; 32], required);
    let sender = local.backends[&1].sender.clone();
    while sender.try_send((key, vec![])).is_ok() {}
    node.connect_direct(&other).await;
    for second in 0..24 {
        local.tick();
        if let Some(checks) = local.inspections.join_next().await {
            local.review(checks.unwrap());
        }
        if second < 8 {
            assert!(local.neighbors.contains_key(&key));
        }
        if local.released.contains_key(&key) {
            break;
        }
        sleep(Duration::from_secs(1)).await;
    }
    assert!(local.released[&key].suppressed);
    assert!(local.neighbors.contains_key(&[3; 32]));
    assert!(!local.reserve(key));
    sent.try_recv().unwrap();
    local.tick();
    assert!(!local.reserve(key));
    assert!(local.backends[&1].pressured);
    assert!(!local.released[&key].pending_close);
    for second in 0..=18 {
        while sent.try_recv().is_ok() {}
        if second == 7 {
            while sender.try_send((key, vec![])).is_ok() {}
        }
        local.tick();
        if let Some(checks) = local.inspections.join_next().await {
            local.review(checks.unwrap());
        }
        assert_eq!(local.reserve(key), second == 18);
        sleep(Duration::from_secs(1)).await;
    }
    for index in 4..68 {
        local.neighbors.insert(
            [index; 32],
            Neighbor {
                backend: 1,
                generation: [index; 16],
                phase: Phase::Offered(Instant::now() + OFFER_TIMEOUT),
                path: None,
            },
        );
    }
    local.neighbors.remove(&[4; 32]);
    deliver(&mut local, key, HELLO, &[3; 16]);
    assert!(local.neighbors.contains_key(&key));
    assert!(local.reserve([254; 32]));
    assert!(!local.neighbors.contains_key(&key));
    local.released.get_mut(&key).unwrap().suppressed = true;
    node.owner
        .get_peer_map()
        .close_peer(other.owner.my_peer_id())
        .await
        .unwrap();
    local.tick();
    let checks = local.inspections.join_next().await.unwrap().unwrap();
    local.review(checks);
    assert!(!local.released.contains_key(&key));
    node.stop().await;
    other.stop().await;
    retained.stop().await;
}
