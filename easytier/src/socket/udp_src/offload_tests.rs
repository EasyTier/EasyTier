//! Each test holds with and without UDP GSO and GRO in the kernel.

use easytier_core::socket::{
    SocketListener,
    udp::{
        MAX_UDP_SESSION_DATAGRAM_SIZE as MAX_SIZE, UdpBindOptions, UdpSessionAcceptKind,
        UdpSessionListenRequest, UdpSessionSocket, new_syn_packet,
    },
};
use tokio::time::{Duration, timeout};

use super::*;
use crate::{common::netns::NetNS, socket::udp::new_runtime_udp_session_listener};

struct Receiver {
    socket: UdpSocket,
    state: CoalescingReceiver,
    buffer: parking_lot::Mutex<BytesMut>,
}

impl Receiver {
    async fn bind(addr: &str) -> Self {
        let socket = UdpSocket::bind(addr).await.unwrap();
        enable_recv_pktinfo(&socket).unwrap();
        Self {
            socket,
            state: Default::default(),
            buffer: Default::default(),
        }
    }

    async fn expect(&self, payload: &[u8], from: &UdpSocket) {
        let received = self.state.recv(&self.socket, &self.buffer, MAX_SIZE);
        let datagram = timeout(Duration::from_secs(5), received)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(datagram.payload.len(), payload.len());
        assert_eq!(datagram.payload, payload);
        assert_eq!(datagram.remote_addr, from.local_addr().unwrap());
        let local_addr = self.socket.local_addr().unwrap();
        assert_eq!(datagram.meta.dst_ip, Some(local_addr.ip()));
    }
}

/// Sends the group like a session does. Only a kernel without GSO may refuse it.
async fn send_group(socket: &UdpSocket, group: &[Bytes], to: SocketAddr, src_ip: Option<IpAddr>) {
    if let Err(err) = send_segments(socket, &Default::default(), group, to, src_ip).await {
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(!segmentation_supported(socket), "{err}");
        for datagram in group {
            socket.send_to(datagram, to).await.unwrap();
        }
    }
}

async fn groups_roundtrip(bind_addr: &str) {
    let sender = UdpSocket::bind(bind_addr).await.unwrap();
    let receiver = Receiver::bind(bind_addr).await;
    let to = receiver.socket.local_addr().unwrap();

    // Long enough to receive both before and after coalescing starts.
    for round in 0..CoalescingReceiver::ENABLE_AFTER as usize / 4 {
        let mut group: Vec<Bytes> = (0..8)
            .map(|idx| vec![(round + idx) as u8; 1000].into())
            .collect();
        group.push(vec![round as u8; 10].into());
        let src_ip = (round % 2 == 0).then(|| to.ip());
        send_group(&sender, &group, to, src_ip).await;
        for datagram in &group {
            receiver.expect(datagram, &sender).await;
        }
    }
    let gro = enable_gro(&receiver.socket).is_ok();
    assert_eq!(receiver.state.0.lock().coalescing, gro);

    // The limit applies to each datagram, also when the kernel coalesced them.
    let oversized: Bytes = vec![1; MAX_SIZE + 1].into();
    let largest: Bytes = vec![2; MAX_SIZE].into();
    let tail = Bytes::from_static(&[3; 32]);
    send_group(&sender, &[oversized.clone(), tail.clone()], to, None).await;
    send_group(&sender, &[largest.clone(), tail.clone()], to, None).await;
    for single in [&oversized, &largest, &Bytes::new()] {
        sender.send_to(single, to).await.unwrap();
    }
    for datagram in [&tail, &largest, &tail, &largest, &Bytes::new()] {
        receiver.expect(datagram, &sender).await;
    }
}

#[tokio::test]
async fn groups_roundtrip_v4() {
    groups_roundtrip("127.0.0.1:0").await;
}

#[tokio::test]
async fn groups_roundtrip_v6() {
    groups_roundtrip("[::1]:0").await;
}

#[tokio::test]
async fn rejected_segments_are_reported_as_unsupported() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // More segments than any kernel accepts.
    let group = vec![Bytes::from_static(&[0; 10]); 1000];
    let err = send_segments(
        &sender,
        &Default::default(),
        &group,
        sender.local_addr().unwrap(),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
}

#[tokio::test]
async fn queued_session_datagrams_stay_separate() {
    let bind = UdpBindOptions::port_bound_listener("0.0.0.0:0".parse().unwrap());
    let mut listener = new_runtime_udp_session_listener(
        "udp://0.0.0.0:0".parse().unwrap(),
        UdpSessionListenRequest::new(bind),
        UdpSessionAcceptKind::EasyTierMux,
        NetNS::new(None),
    );
    listener.listen().await.unwrap();
    let port = listener.local_url().port().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = SocketAddr::from(([127, 0, 0, 2], port));
    let syn = new_syn_packet(0x1122_3344, 0x0102_0304_0506_0708).into_bytes();
    client.send_to(&syn, target).await.unwrap();
    let session = timeout(Duration::from_secs(5), listener.accept_session())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0; 1024];
    let sack = timeout(Duration::from_secs(5), client.recv_from(&mut buf));
    sack.await.unwrap().unwrap();

    // Both are queued before the session task runs.
    let (first, second) = tokio::join!(session.send(&[1; 100]), session.send(&[2; 100]));
    assert_eq!((first.unwrap(), second.unwrap()), (100, 100));
    let mut sizes = Vec::new();
    for value in [1, 2] {
        let received = timeout(Duration::from_secs(5), client.recv_from(&mut buf));
        let (len, source) = received.await.unwrap().unwrap();
        assert_eq!(source, target);
        assert!(buf[..len].ends_with(&[value; 100]));
        sizes.push(len);
    }
    assert_eq!(sizes[0], sizes[1]);
}
