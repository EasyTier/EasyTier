use std::{pin::Pin, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use easytier_proto::common::{Flags, SecureModeConfig};
use futures::{SinkExt as _, StreamExt as _};
use hmac::Hmac;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::foundation::time::{Duration, timeout};

use crate::{
    config::PeerId,
    foundation::token_bucket::{ArcByteLimiter, ByteLimiter},
    packet::{PacketType, ZCPacket},
    peers::{
        PeerConnectionOrigin, PeerPacketIngress,
        conn::{
            peer_conn::{PeerConn, PeerConnId},
            peer_map::PeerMap,
            peer_session::{PeerSession, PeerSessionStore, SessionKey},
        },
        context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest, PeerContext},
        create_packet_recv_chan,
        error::Error,
        recv_packet_envelope_from_chan,
        test_support::NoopPeerContext,
    },
    proto::peer_rpc::{
        PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb, PeerConnSessionActionPb,
        PeerIdentityType, SecureAuthLevel,
    },
    tunnel::{Tunnel, ZCPacketSink, ZCPacketStream, ring::create_ring_tunnel_pair},
};

struct RejectingRecvLimiter;

impl ByteLimiter for RejectingRecvLimiter {
    fn try_consume(&self, _bytes: u64) -> bool {
        false
    }
}

struct LimitedPeerContext {
    limiter: ArcByteLimiter,
}

impl PeerContext for LimitedPeerContext {
    fn network_identity(&self) -> NetworkIdentity {
        NetworkIdentity::default()
    }

    fn recv_limiter(
        &self,
        _network_name: &str,
        _is_foreign_network: bool,
    ) -> Option<ArcByteLimiter> {
        Some(self.limiter.clone())
    }
}

impl PeerConn {
    #[tracing::instrument]
    async fn do_handshake_as_server(&mut self) -> Result<(), Error> {
        self.do_handshake_as_server_ext(|_, _| Ok(())).await
    }
}

fn secure_mode_config(peer_key: u8) -> crate::proto::common::SecureModeConfig {
    let private = StaticSecret::from([peer_key; 32]);
    let public = PublicKey::from(&private);
    crate::proto::common::SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
        local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
    }
}

#[tokio::test]
async fn peer_conn_handshake_over_memory_tunnel() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert_eq!(client.get_peer_id(), 2);
    assert_eq!(server.get_peer_id(), 1);
    assert_eq!(client.get_conn_info().features, ["liveness-echo-v1"]);
    assert_eq!(server.get_conn_info().features, ["liveness-echo-v1"]);
}

#[tokio::test(start_paused = true)]
async fn peer_conn_pingpong_continues_while_a_secure_relay_batch_drains() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::{SinkExt, StreamExt};

    use crate::tunnel::{Tunnel, TunnelError, wrapper::TunnelWrapper};

    let wrap = |tunnel: Box<dyn Tunnel>, slow: bool, pongs: Arc<AtomicUsize>| {
        let info = tunnel.info();
        let (stream, sink) = tunnel.split();
        let stream = stream.inspect(move |packet| {
            if packet.as_ref().is_ok_and(|packet| {
                packet
                    .peer_manager_header()
                    .is_some_and(|header| header.packet_type == PacketType::Pong as u8)
            }) {
                pongs.fetch_add(1, Ordering::Relaxed);
            }
        });
        let sink = sink.with(move |packet: ZCPacket| async move {
            if slow
                && packet
                    .peer_manager_header()
                    .is_some_and(|header| header.packet_type == PacketType::RpcReq as u8)
            {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            Ok::<_, TunnelError>(packet)
        });
        Box::new(TunnelWrapper::new(stream, sink, info)) as Box<dyn Tunnel>
    };
    let pongs = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        Arc::new(NoopPeerContext::default()),
        wrap(client_tunnel, true, pongs[0].clone()),
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        Arc::new(NoopPeerContext::default()),
        wrap(server_tunnel, false, pongs[1].clone()),
        Arc::new(PeerSessionStore::new()),
    );
    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();
    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    client.start_recv_loop(client_tx).await;
    server.start_recv_loop(server_tx).await;
    client.start_pingpong();
    server.start_pingpong();
    let session = Arc::new(PeerSession::new(
        3,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    ));
    let endpoint = PeerSession::new(
        1,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    );
    let destination = 3;
    let packets = (0..207u32)
        .map(|sequence| {
            let mut packet = ZCPacket::new_with_payload(&vec![sequence as u8; 1200]);
            packet.mut_payload()[..4].copy_from_slice(&sequence.to_le_bytes());
            packet.fill_peer_manager_hdr(1, destination, PacketType::RpcReq as u8);
            packet.peer_session = Some(session.clone());
            packet
        })
        .collect();
    client.send_msg(ZCPacket::batch(packets)).await.unwrap();
    timeout(Duration::from_secs(100), async {
        for sequence in 0..207u32 {
            let mut packet = server_rx.recv().await.unwrap();
            assert_eq!(
                packet.peer_manager_header().unwrap().packet_type,
                PacketType::RpcReq as u8
            );
            assert!(packet.peer_manager_header().unwrap().is_encrypted());
            endpoint
                .decrypt_payload(1, destination, &mut packet)
                .unwrap();
            assert_eq!(packet.payload()[..4], sequence.to_le_bytes());
            assert_eq!(packet.payload()[4..], vec![sequence as u8; 1196]);
            if sequence == 100 {
                // Actual native Pongs were received before half of the batch
                // finished; business-packet liveness echoes cannot satisfy this.
                for received in &pongs {
                    assert!(received.load(Ordering::Relaxed) > 0);
                }
            }
            assert!(!client.is_closed());
            assert!(!server.is_closed());
        }
    })
    .await
    .expect("slow RPC batch did not drain while native pingpong was running");
}

#[tokio::test]
async fn peer_conn_handshake_anonymizes_foreign_network_names() {
    for (client_secure, server_secure) in [(false, false), (false, true), (true, true)] {
        for (client_name, expected_reply) in
            [("", "fg-"), ("foreign", "fg-foreign"), ("net", "net")]
        {
            let client_identity = if client_name == "net" {
                NetworkIdentity::new(client_name.to_owned(), "secret".to_owned())
            } else {
                // No name or secret is required to send a valid plaintext request:
                // the client sends a 32-byte all-zero digest without a secret.
                NetworkIdentity::new_credential(client_name.to_owned())
            };
            let mut client_ctx = NoopPeerContext::new(client_identity);
            let mut server_ctx =
                NoopPeerContext::new(NetworkIdentity::new("net".to_owned(), "secret".to_owned()));
            if client_secure {
                client_ctx = client_ctx.with_secure_mode(secure_mode_config(1));
            }
            if server_secure {
                server_ctx = server_ctx.with_secure_mode(secure_mode_config(2));
            }

            let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(
                1,
                Arc::new(client_ctx),
                client_tunnel,
                Arc::new(PeerSessionStore::new()),
            );
            let mut server = PeerConn::new(
                2,
                Arc::new(server_ctx),
                server_tunnel,
                Arc::new(PeerSessionStore::new()),
            );
            let (client_ret, server_ret) = timeout(Duration::from_secs(1), async {
                tokio::join!(
                    client.do_handshake_as_client(),
                    server.do_handshake_as_server()
                )
            })
            .await
            .expect("memory tunnel handshake should complete");

            client_ret.unwrap();
            server_ret.unwrap();
            assert_eq!(
                client.get_network_identity().network_name,
                expected_reply,
                "client_name={client_name:?}, client_secure={client_secure}, server_secure={server_secure}",
            );
            assert_eq!(server.get_network_identity().network_name, client_name);
            assert_eq!(
                !client.get_conn_info().noise_remote_static_pubkey.is_empty(),
                client_secure,
            );
        }
    }
}

#[tokio::test]
async fn peer_recv_limit_drops_excess_data_without_blocking_ping() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(LimitedPeerContext {
        limiter: Arc::new(RejectingRecvLimiter),
    });

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    client.start_recv_loop(client_tx).await;
    server.start_recv_loop(server_tx).await;

    let client_rx_packets = client.get_stats().rx_packets;

    let mut data = ZCPacket::new_with_payload(b"over limit");
    data.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client.send_msg(data).await.unwrap();

    let mut ping = ZCPacket::new_with_payload(&[]);
    ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
    client.send_msg(ping).await.unwrap();

    timeout(Duration::from_secs(1), async {
        while client.get_stats().rx_packets == client_rx_packets {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("receive limiting must not block the following pong");

    assert!(
        timeout(Duration::from_millis(50), server_rx.recv())
            .await
            .is_err(),
        "over-limit data packet should be dropped"
    );
}

#[tokio::test]
async fn peer_conn_noise_handshake_advertises_liveness_echo() {
    fn context(peer_key: u8) -> Arc<NoopPeerContext> {
        Arc::new(
            NoopPeerContext::new(NetworkIdentity {
                network_name: "net".to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            })
            .with_secure_mode(secure_mode_config(peer_key)),
        )
    }

    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        context(1),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        context(2),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert_eq!(
        client.get_conn_info().features,
        ["liveness-echo-v1", "encrypted-root-v1"]
    );
    assert_eq!(
        server.get_conn_info().features,
        ["liveness-echo-v1", "encrypted-root-v1"]
    );
}

#[tokio::test]
async fn peer_conn_handshake_matches_plaintext_secret_identity() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::new(NetworkIdentity {
        network_name: "net".to_string(),
        network_secret: Some("secret".to_string()),
        network_secret_digest: None,
    }));
    let server_ctx = Arc::new(NoopPeerContext::new(NetworkIdentity {
        network_name: "net".to_string(),
        network_secret: Some("secret".to_string()),
        network_secret_digest: None,
    }));

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert!(client.matches_local_network_secret());
    assert!(server.matches_local_network_secret());
}

/// Supplies the secret digest an initiator puts into Noise msg3, such as the
/// empty digest produced by HMAC digest mode without a network secret.
struct SecretDigestPeerContext {
    inner: NoopPeerContext,
    secret_digest: Vec<u8>,
}

impl PeerContext for SecretDigestPeerContext {
    fn network_identity(&self) -> NetworkIdentity {
        self.inner.network_identity()
    }

    fn flags(&self) -> Flags {
        self.inner.flags()
    }

    fn secure_mode(&self) -> Option<SecureModeConfig> {
        self.inner.secure_mode()
    }

    fn secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
        self.inner.secret_proof(challenge)
    }

    fn secret_digest(&self, _network_identity: &NetworkIdentity) -> Vec<u8> {
        self.secret_digest.clone()
    }
}

/// Test-only Noise endpoint that speaks the PeerConn handshake over one end of
/// a memory tunnel. Tests can send custom messages and inspect the real peer's
/// responses.
pub(super) struct NoiseTestPeer {
    peer_id: PeerId,
    hs: snow::HandshakeState,
    stream: Pin<Box<dyn ZCPacketStream>>,
    sink: Pin<Box<dyn ZCPacketSink>>,
}

impl NoiseTestPeer {
    const PRIVATE_KEY: [u8; 32] = [0x11; 32];

    pub(super) fn new(peer_id: PeerId, tunnel: Box<dyn Tunnel>, initiator: bool) -> Self {
        let builder = snow::Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap())
            .prologue(b"easytier-peerconn-noise")
            .unwrap()
            .local_private_key(&Self::PRIVATE_KEY)
            .unwrap();
        let hs = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .unwrap();
        let (stream, sink) = tunnel.split();
        Self {
            peer_id,
            hs,
            stream,
            sink,
        }
    }

    pub(super) fn public_key() -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(Self::PRIVATE_KEY)).to_bytes()
    }

    pub(super) fn handshake_hash(&self) -> &[u8] {
        self.hs.get_handshake_hash()
    }

    pub(super) async fn send(
        &mut self,
        msg: impl prost::Message,
        packet_type: PacketType,
        dst: PeerId,
    ) {
        let mut noise_msg = vec![0u8; 4096];
        let len = self
            .hs
            .write_message(&msg.encode_to_vec(), &mut noise_msg)
            .unwrap();
        let mut packet = ZCPacket::new_with_payload(&noise_msg[..len]);
        packet.fill_peer_manager_hdr(self.peer_id, dst, packet_type as u8);
        self.sink.send(packet).await.unwrap();
    }

    /// Returns the decoded message and the sender's peer ID.
    pub(super) async fn recv<Msg: prost::Message + Default>(
        &mut self,
        packet_type: PacketType,
    ) -> (Msg, PeerId) {
        let packet = self.stream.next().await.unwrap().unwrap();
        assert_eq!(
            packet.peer_manager_header().unwrap().packet_type,
            packet_type as u8
        );
        let mut payload = vec![0u8; 4096];
        let len = self
            .hs
            .read_message(packet.payload(), &mut payload)
            .unwrap();
        (
            Msg::decode(&payload[..len]).unwrap(),
            packet.get_src_peer_id().unwrap(),
        )
    }
}

pub(super) fn admin_context(peer_key: u8) -> ArcPeerContext {
    Arc::new(
        NoopPeerContext::new(NetworkIdentity::new("net".into(), "secret".into()))
            .with_secure_mode(secure_mode_config(peer_key)),
    )
}

#[tokio::test]
async fn parallel_create_selects_one_root_across_both_endpoints() {
    let clients = Arc::new(PeerSessionStore::new());
    let servers = Arc::new(PeerSessionStore::new());
    let client_ctx = admin_context(1);
    let server_ctx = admin_context(2);
    let connect = || {
        let (left, right) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx.clone(), left, clients.clone());
        let mut server = PeerConn::new(2, server_ctx.clone(), right, servers.clone());
        async move {
            let send = async move { client.do_handshake_as_client().await.map(|_| client) };
            let receive = async move { server.do_handshake_as_server().await.map(|_| server) };
            tokio::join!(send, receive)
        }
    };
    let (first, second) = tokio::join!(connect(), connect());
    let mut pairs = [first, second];
    let mut client_winners = 0;
    let mut server_winners = 0;
    for (client, _) in &mut pairs {
        if let Ok(client) = client
            && client.commit_session(&client_ctx).is_ok()
        {
            client_winners += 1;
        }
    }
    for (_, server) in pairs.iter_mut().rev() {
        if let Ok(server) = server
            && server.commit_session(&server_ctx).is_ok()
        {
            server_winners += 1;
        }
    }
    assert_eq!((client_winners, server_winners), (1, 1));
    let left = clients.get(&SessionKey::new("net".into(), 2)).unwrap();
    let right = servers.get(&SessionKey::new("net".into(), 1)).unwrap();
    assert!(left.root_key() == right.root_key());
    let mut packet = ZCPacket::new_with_payload(b"after parallel CREATE");
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    left.encrypt_payload(1, 2, &mut packet).unwrap();
    right.decrypt_payload(1, 2, &mut packet).unwrap();
    assert_eq!(packet.payload(), b"after parallel CREATE");
}

fn credential_context(peer_key: u8) -> ArcPeerContext {
    Arc::new(
        NoopPeerContext::new(NetworkIdentity::new_credential("net".into()))
            .with_secure_mode(secure_mode_config(peer_key)),
    )
}

#[tokio::test]
async fn unknown_credential_cannot_become_a_shared_node() {
    let (left, right) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(1, credential_context(1), left, Arc::default());
    let mut server = PeerConn::new(2, credential_context(2), right, Arc::default());
    let (sent, _) = tokio::join!(
        async move { client.do_handshake_as_client().await },
        server.do_handshake_as_server()
    );
    assert!(
        matches!(sent, Err(Error::WaitRespError(reason)) if reason.contains("authentication failed"))
    );
}

#[tokio::test]
async fn unverified_msg2_is_connection_only() {
    let context = credential_context(1);
    let sessions = Arc::new(PeerSessionStore::new());
    let (left, right) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
    let mut server = PeerConn::new(
        2,
        admin_context(2),
        right,
        Arc::new(PeerSessionStore::new()),
    );
    let (sent, received) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    sent.unwrap();
    assert!(received.is_err());
    assert_eq!(
        client.get_conn_info().secure_auth_level,
        SecureAuthLevel::EncryptedUnauthenticated as i32
    );
    assert_ne!(client.get_peer_identity_type(), PeerIdentityType::Admin);
    client.commit_session(&context).unwrap();
    let key = SessionKey::new("net".into(), 2);
    assert!(sessions.get(&key).is_none());
    assert!(sessions.generation(&key).is_none());
    assert!(sessions.reject_downgrade(&key).is_ok());
}

#[tokio::test]
async fn noise_commit_after_admission_preserves_session_on_reconnect() {
    let client_store = Arc::new(PeerSessionStore::new());
    let server_store = Arc::new(PeerSessionStore::new());
    let client_ctx = admin_context(1);
    let server_ctx = admin_context(2);
    let client_key = SessionKey::new("net".into(), 2);
    let server_key = SessionKey::new("net".into(), 1);
    for hint in [None, None, Some(2)] {
        let previous = server_store.get(&server_key);
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let mut client = PeerConn::new_with_peer_id_hint_and_origin(
            1,
            client_ctx.clone(),
            client_tunnel,
            hint,
            client_store.clone(),
            PeerConnectionOrigin::Manual,
        );
        let mut server = PeerConn::new(2, server_ctx.clone(), server_tunnel, server_store.clone());
        let (sent, received) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server()
        );
        sent.unwrap();
        received.unwrap();
        if previous.is_none() {
            assert!(client_store.get(&client_key).is_none());
            assert!(server_store.get(&server_key).is_none());
        }
        client.commit_session(&client_ctx).unwrap();
        server.commit_session(&server_ctx).unwrap();
        let current = server_store.get(&server_key).unwrap();
        assert!(current.root_key() == client_store.get(&client_key).unwrap().root_key());
        if let Some(previous) = previous {
            assert!(Arc::ptr_eq(&current, &previous));
        }
        assert!(server.commit_session(&server_ctx).is_err());
    }
}

#[tokio::test]
async fn noise_unconfirmed_candidate_never_enters_the_session_store() {
    let store = Arc::new(PeerSessionStore::new());
    let key = SessionKey::new("net".into(), 1);
    for declared_private in [0x11, 0x22] {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let mut client = NoiseTestPeer::new(1, client_tunnel, true);
        let mut server = PeerConn::new(2, admin_context(2), server_tunnel, store.clone());
        let initiator = async {
            let public = PublicKey::from(&StaticSecret::from([declared_private; 32]));
            let request = PeerConnNoiseMsg1Pb {
                version: 1,
                a_network_name: "net".into(),
                a_conn_id: Some(uuid::Uuid::new_v4().into()),
                client_encryption_algorithm: "aes-gcm".into(),
                features: vec!["encrypted-root-v1".into()],
                client_static_pubkey: Some(public.as_bytes().to_vec()),
                ..Default::default()
            };
            client
                .send(request, PacketType::NoiseHandshakeMsg1, 0)
                .await;
            let (response, peer) = client
                .recv::<PeerConnNoiseMsg2Pb>(PacketType::NoiseHandshakeMsg2)
                .await;
            assert!(response.root_key_32.is_none());
            assert_eq!(response.encrypted_root_key.unwrap().len(), 80);
            assert!(!store.contains_valid(&key));
            client
                .send(
                    PeerConnNoiseMsg3Pb {
                        a_conn_id_echo: response.a_conn_id_echo,
                        b_conn_id_echo: response.b_conn_id,
                        secret_proof_32: Some(vec![0; 32]),
                        ..Default::default()
                    },
                    PacketType::NoiseHandshakeMsg3,
                    peer,
                )
                .await;
        };
        let ((), result) = tokio::join!(initiator, server.do_handshake_as_server());
        let error = result.unwrap_err().to_string();
        assert!(error.contains(if declared_private == 0x11 {
            "authentication failed"
        } else {
            "client key mismatch"
        }));
        assert!(!store.contains_valid(&key));
    }
}

/// Sends msg1 and a msg3 that carries `secret_digest` and no secret proof to a
/// responder in network "net", then returns the responder and its result.
async fn noise_handshake_with_msg3_secret_digest(
    client_network_name: &str,
    secret_digest: Vec<u8>,
) -> (PeerConn, Result<(), Error>) {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = NoiseTestPeer::new(1, client_tunnel, true);
    let mut server = PeerConn::new(
        2,
        Arc::new(
            NoopPeerContext::new(NetworkIdentity::new("net".to_owned(), "secret".to_owned()))
                .with_secure_mode(secure_mode_config(2)),
        ),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let a_conn_id = uuid::Uuid::new_v4();
    let initiator = async {
        let msg1 = PeerConnNoiseMsg1Pb {
            version: 1,
            a_network_name: client_network_name.to_owned(),
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: "aes-gcm".to_owned(),
            ..Default::default()
        };
        client
            .send(msg1, PacketType::NoiseHandshakeMsg1, PeerId::default())
            .await;
        let (msg2, server_peer_id) = client
            .recv::<PeerConnNoiseMsg2Pb>(PacketType::NoiseHandshakeMsg2)
            .await;
        let msg3 = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2.b_conn_id,
            secret_proof_32: None,
            secret_digest,
        };
        client
            .send(msg3, PacketType::NoiseHandshakeMsg3, server_peer_id)
            .await;
    };
    let ((), server_ret) = timeout(Duration::from_secs(1), async {
        tokio::join!(initiator, server.do_handshake_as_server())
    })
    .await
    .expect("memory tunnel handshake should complete");

    (server, server_ret)
}

#[tokio::test]
async fn peer_conn_noise_responder_checks_msg3_secret_digest_length() {
    let cases = [
        // Released initiators send an empty digest in HMAC digest mode without
        // a network secret. It keeps the existing "no digest" meaning.
        (Vec::new(), Some(NetworkSecretDigest::default())),
        (vec![7; 32], Some([7; 32])),
        (vec![7; 31], None),
        (vec![7; 33], None),
    ];

    for (msg3_secret_digest, expected_digest) in cases {
        let digest_len = msg3_secret_digest.len();
        let (server, server_ret) =
            noise_handshake_with_msg3_secret_digest("foreign", msg3_secret_digest).await;

        let Some(expected_digest) = expected_digest else {
            let Err(Error::WaitRespError(message)) = server_ret else {
                panic!("responder should reject a {digest_len}-byte digest: {server_ret:?}");
            };
            assert!(
                message.contains("invalid network secret digest length"),
                "unexpected responder error: {message}"
            );
            continue;
        };

        server_ret.unwrap();
        let server_view = server.get_network_identity();
        assert_eq!(server_view.network_name, "foreign");
        assert_eq!(server_view.network_secret_digest, Some(expected_digest));
        assert!(!server.matches_local_network_secret());
        assert_eq!(
            server.get_conn_info().secure_auth_level,
            SecureAuthLevel::EncryptedUnauthenticated as i32
        );
        assert_eq!(
            server.get_peer_identity_type(),
            PeerIdentityType::Credential
        );
    }
}

#[tokio::test]
async fn peer_conn_noise_empty_secret_digest_does_not_bypass_authentication() {
    // Same network, no secret proof and an untrusted static key.
    let (_server, server_ret) = noise_handshake_with_msg3_secret_digest("net", Vec::new()).await;

    let Err(Error::WaitRespError(message)) = server_ret else {
        panic!("responder should reject an unauthenticated peer: {server_ret:?}");
    };
    assert!(
        message.contains("authentication failed"),
        "unexpected responder error: {message}"
    );
}

#[tokio::test]
async fn peer_conn_noise_initiator_sends_zero_digest_without_secret_digest() {
    // HMAC digest mode without a network secret produces an empty digest.
    let client_ctx = SecretDigestPeerContext {
        inner: NoopPeerContext::new(NetworkIdentity::new_credential("foreign".to_owned()))
            .with_secure_mode(secure_mode_config(1)),
        secret_digest: Vec::new(),
    };
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        Arc::new(client_ctx),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = NoiseTestPeer::new(2, server_tunnel, false);

    let responder = async {
        let (msg1, client_peer_id) = server
            .recv::<PeerConnNoiseMsg1Pb>(PacketType::NoiseHandshakeMsg1)
            .await;
        let msg2 = PeerConnNoiseMsg2Pb {
            b_network_name: format!("fg-{}", msg1.a_network_name),
            role_hint: 2,
            action: PeerConnSessionActionPb::Create as i32,
            root_key_32: Some(vec![9; 32]),
            b_conn_id: Some(uuid::Uuid::new_v4().into()),
            a_conn_id_echo: msg1.a_conn_id,
            server_encryption_algorithm: "aes-gcm".to_owned(),
            ..Default::default()
        };
        server
            .send(msg2, PacketType::NoiseHandshakeMsg2, client_peer_id)
            .await;
        server
            .recv::<PeerConnNoiseMsg3Pb>(PacketType::NoiseHandshakeMsg3)
            .await
            .0
    };
    let (client_ret, msg3) = timeout(Duration::from_secs(1), async {
        tokio::join!(client.do_handshake_as_client(), responder)
    })
    .await
    .expect("memory tunnel handshake should complete");

    client_ret.unwrap();
    assert_eq!(msg3.secret_digest, vec![0; 32]);
    assert_eq!(
        client.get_network_identity().network_secret_digest,
        Some(NetworkSecretDigest::default())
    );
}

#[tokio::test]
async fn local_packet_channel_injection_has_no_attached_privilege() {
    let (sender, mut receiver) = create_packet_recv_chan();
    let mut packet = ZCPacket::new_with_payload(b"local");
    packet.fill_peer_manager_hdr(77, 3, PacketType::Data as u8);

    sender.send(packet).await.unwrap();

    let envelope = recv_packet_envelope_from_chan(&mut receiver).await.unwrap();
    let (_, ingress) = envelope.into_parts();
    assert_eq!(ingress, PeerPacketIngress::Local);
    assert!(!ingress.is_attached());
}

#[tokio::test]
async fn peer_map_forwards_packet_over_memory_tunnel() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server_conn = PeerConn::new(2, server_ctx.clone(), server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client_conn.do_handshake_as_client(),
        server_conn.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);

    client_map.add_new_peer_conn(client_conn).await.unwrap();
    server_map.add_new_peer_conn(server_conn).await.unwrap();

    let mut packet = ZCPacket::new_with_payload(b"hello");
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map.send_msg_directly(packet, 2).await.unwrap();

    let received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.payload(), b"hello");
}

#[tokio::test]
async fn peer_channel_uses_admission_origin_instead_of_packet_header() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server_conn = PeerConn::new_with_peer_id_hint_and_origin(
        2,
        server_ctx.clone(),
        server_tunnel,
        None,
        peer_session_store,
        PeerConnectionOrigin::Attached,
    );
    let (client_ret, server_ret) = tokio::join!(
        client_conn.do_handshake_as_client(),
        server_conn.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();
    let server_conn_id = server_conn.get_conn_id();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);
    client_map.add_new_peer_conn(client_conn).await.unwrap();
    server_map.add_new_peer_conn(server_conn).await.unwrap();
    assert!(server_map.has_direct_attached_peer(1));

    let mut packet = ZCPacket::new_with_payload(b"forged source");
    packet.fill_peer_manager_hdr(77, 3, PacketType::Data as u8);
    client_map.send_msg_directly(packet, 2).await.unwrap();

    let envelope = timeout(
        Duration::from_secs(1),
        recv_packet_envelope_from_chan(&mut server_rx),
    )
    .await
    .unwrap()
    .unwrap();
    let (received, ingress) = envelope.into_parts();
    assert_eq!(
        received.peer_manager_header().unwrap().from_peer_id.get(),
        77
    );
    assert_eq!(
        ingress,
        PeerPacketIngress::Peer {
            peer_id: 1,
            conn_id: server_conn_id,
            origin: PeerConnectionOrigin::Attached,
            noise_identity: None,
        }
    );
}

#[tokio::test]
async fn peer_map_reselects_cached_connection_after_close() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel_a, server_tunnel_a) = create_ring_tunnel_pair();
    let (client_tunnel_b, server_tunnel_b) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn_a = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel_a,
        peer_session_store.clone(),
    );
    let mut server_conn_a = PeerConn::new(
        2,
        server_ctx.clone(),
        server_tunnel_a,
        peer_session_store.clone(),
    );
    let mut client_conn_b = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel_b,
        peer_session_store.clone(),
    );
    let mut server_conn_b =
        PeerConn::new(2, server_ctx.clone(), server_tunnel_b, peer_session_store);

    let (client_a_ret, server_a_ret, client_b_ret, server_b_ret) = tokio::join!(
        client_conn_a.do_handshake_as_client(),
        server_conn_a.do_handshake_as_server(),
        client_conn_b.do_handshake_as_client(),
        server_conn_b.do_handshake_as_server(),
    );
    client_a_ret.unwrap();
    server_a_ret.unwrap();
    client_b_ret.unwrap();
    server_b_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);

    client_map.add_new_peer_conn(client_conn_a).await.unwrap();
    client_map.add_new_peer_conn(client_conn_b).await.unwrap();
    server_map.add_new_peer_conn(server_conn_a).await.unwrap();
    server_map.add_new_peer_conn(server_conn_b).await.unwrap();

    let mut first_packet = ZCPacket::new_with_payload(b"first");
    first_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map.send_msg_directly(first_packet, 2).await.unwrap();
    let first_received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_received.payload(), b"first");

    let first_conn_id = client_map.get_peer_default_conn_id(2).await.unwrap();
    assert_ne!(first_conn_id, PeerConnId::default());
    client_map.close_peer_conn(2, &first_conn_id).await.unwrap();
    timeout(Duration::from_secs(1), async {
        while client_map.get_peer_default_conn_id(2).await == Some(first_conn_id) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut second_packet = ZCPacket::new_with_payload(b"second");
    second_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map
        .send_msg_directly(second_packet, 2)
        .await
        .unwrap();
    let second_received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second_received.payload(), b"second");
    assert_ne!(
        client_map.get_peer_default_conn_id(2).await,
        Some(first_conn_id)
    );
}

/// An admin node that trusts every credential.
struct TrustingAdminContext(NoopPeerContext);

impl crate::peers::context::PeerContext for TrustingAdminContext {
    fn network_identity(&self) -> NetworkIdentity {
        self.0.network_identity()
    }

    fn flags(&self) -> crate::proto::common::Flags {
        self.0.flags()
    }

    fn secure_mode(&self) -> Option<crate::proto::common::SecureModeConfig> {
        self.0.secure_mode()
    }

    fn secret_proof(&self, challenge: &[u8]) -> Option<hmac::Hmac<sha2::Sha256>> {
        self.0.secret_proof(challenge)
    }

    fn is_credential_trusted(&self, _pubkey: &[u8], _network_name: &str) -> bool {
        true
    }
}

#[tokio::test]
async fn client_only_sends_the_secret_digest_to_nodes_that_need_it() {
    let identity = NetworkIdentity::new("net".into(), "secret".into());
    let digest = identity.secret_digest().unwrap();
    // The server is a credential peer, an admin node or a shared node.
    for (role_hint, knows_secret, local_network_only, expected) in [
        (1, false, false, Some([0; 32])),
        (1, true, false, Some(digest)),
        (1, true, true, Some(digest)),
        (2, false, false, Some(digest)),
        (2, false, true, None),
    ] {
        let context: ArcPeerContext = Arc::new(TrustingAdminContext(
            NoopPeerContext::new(identity.clone()).with_secure_mode(secure_mode_config(1)),
        ));
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, context.clone(), client_tunnel, Arc::default());
        client.set_local_network_only(local_network_only);
        let mut server = NoiseTestPeer::new(2, server_tunnel, false);
        let responder = async {
            let (msg1, client_peer_id) = server
                .recv::<PeerConnNoiseMsg1Pb>(PacketType::NoiseHandshakeMsg1)
                .await;
            let proof = context.secret_proof(server.handshake_hash()).unwrap();
            let msg2 = PeerConnNoiseMsg2Pb {
                b_network_name: if role_hint == 1 {
                    msg1.a_network_name.clone()
                } else {
                    format!("fg-{}", msg1.a_network_name)
                },
                role_hint,
                action: PeerConnSessionActionPb::Create as i32,
                root_key_32: Some(vec![9; 32]),
                b_conn_id: Some(uuid::Uuid::new_v4().into()),
                a_conn_id_echo: msg1.a_conn_id,
                secret_proof_32: knows_secret
                    .then(|| hmac::Mac::finalize(proof).into_bytes().to_vec()),
                server_encryption_algorithm: "aes-gcm".to_owned(),
                ..Default::default()
            };
            server
                .send(msg2, PacketType::NoiseHandshakeMsg2, client_peer_id)
                .await;
            let msg3 = server.recv::<PeerConnNoiseMsg3Pb>(PacketType::NoiseHandshakeMsg3);
            timeout(Duration::from_millis(200), msg3)
                .await
                .ok()
                .map(|(msg3, _)| msg3.secret_digest)
        };
        let (client_ret, sent_digest) = tokio::join!(client.do_handshake_as_client(), responder);
        assert_eq!(client_ret.is_ok(), expected.is_some(), "{client_ret:?}");
        assert_eq!(sent_digest, expected.map(|digest| digest.to_vec()));
    }
}

#[path = "pubkey_lease_contract_tests.rs"]
mod pubkey_lease_contract_tests;
