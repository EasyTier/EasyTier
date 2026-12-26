//! Shared QUIC configuration and version negotiation for proxies and native tunnels.

use anyhow::Context;
use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, ServerConfig,
    TransportConfig, congestion::BbrConfig,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};

mod crypto {
    use crate::tunnel::quic::QUIC_VERSION_ETQ1;
    use bytes::{Buf, BytesMut};
    use quinn_proto::crypto::{
        ClientConfig, ExportKeyingMaterialError, KeyPair, Keys, ServerConfig, Session,
        UnsupportedVersion,
    };
    use quinn_proto::transport_parameters::TransportParameters;
    use quinn_proto::{
        ConnectError, ConnectionId, Side, TransportError,
        crypto::{CryptoError, HeaderKey, PacketKey},
    };
    use seahash::SeaHasher;
    use std::any::Any;
    use std::{hash::Hasher, sync::Arc};
    use tracing::{error, instrument, trace};

    #[derive(Debug, Clone, Copy)]
    struct CryptoKey {
        /// Bind the packet checksum to the packet number so that a truncated
        /// packet number decoded out of window (RFC 9000 Appendix A) fails
        /// authentication instead of acknowledging an unsent packet number.
        pn_bound: bool,
    }

    impl CryptoKey {
        fn for_version(version: u32) -> Self {
            Self {
                pn_bound: version == QUIC_VERSION_ETQ1,
            }
        }

        fn header(self) -> KeyPair<Box<dyn HeaderKey>> {
            KeyPair {
                local: Box::new(self),
                remote: Box::new(self),
            }
        }

        fn packet(self) -> KeyPair<Box<dyn PacketKey>> {
            KeyPair {
                local: Box::new(self),
                remote: Box::new(self),
            }
        }

        fn keys(self) -> Keys {
            Keys {
                header: self.header(),
                packet: self.packet(),
            }
        }
    }

    impl HeaderKey for CryptoKey {
        fn decrypt(&self, _: usize, _: &mut [u8]) {}
        fn encrypt(&self, _: usize, _: &mut [u8]) {}
        fn sample_size(&self) -> usize {
            0
        }
    }

    impl CryptoKey {
        fn checksum(slices: &[&[u8]]) -> u64 {
            let mut hasher = SeaHasher::default();
            for slice in slices {
                hasher.write(&(slice.len() as u64).to_le_bytes());
                hasher.write(slice);
            }
            hasher.finish()
        }

        // The packet number is mixed into the checksum before the slices. Real
        // QUIC derives the AEAD nonce from the packet number, so a number
        // decoded differently from how it was encoded fails authentication;
        // this mirrors that property for the SeaHash integrity check.
        fn checksum_with_packet(packet: u64, slices: &[&[u8]]) -> u64 {
            let mut hasher = SeaHasher::default();
            hasher.write(&packet.to_le_bytes());
            for slice in slices {
                hasher.write(&(slice.len() as u64).to_le_bytes());
                hasher.write(slice);
            }
            hasher.finish()
        }

        fn checksum_for(&self, packet: u64, slices: &[&[u8]]) -> u64 {
            if self.pn_bound {
                Self::checksum_with_packet(packet, slices)
            } else {
                Self::checksum(slices)
            }
        }
    }

    impl PacketKey for CryptoKey {
        #[instrument(level = "trace")]
        fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
            let (header, rest) = buf.split_at_mut(header_len);
            let (payload, tag) = rest.split_at_mut(rest.len() - self.tag_len());
            let checksum = self.checksum_for(packet, &[header, payload]);
            tag.copy_from_slice(&checksum.to_be_bytes());
            trace!(checksum, ?header, ?payload, ?tag);
        }

        #[instrument(level = "trace")]
        fn decrypt(
            &self,
            packet: u64,
            header: &[u8],
            payload: &mut BytesMut,
        ) -> Result<(), CryptoError> {
            let tag = payload.split_off(payload.len() - self.tag_len()).get_u64();
            trace!(tag, ?payload);
            let checksum = self.checksum_for(packet, &[header, payload]);
            if checksum != tag {
                error!(tag, checksum, "checksum mismatch");
                return Err(CryptoError);
            }
            Ok(())
        }

        fn tag_len(&self) -> usize {
            8
        }

        fn confidentiality_limit(&self) -> u64 {
            u64::MAX
        }

        fn integrity_limit(&self) -> u64 {
            1 << 36
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HandshakeState {
        EmitInitial,
        EmitHandshake,
        Done,
    }

    #[derive(Debug)]
    struct QuicSession {
        side: Side,
        key: CryptoKey,
        state: HandshakeState,
        local: TransportParameters,
        remote: Option<TransportParameters>,
    }

    impl QuicSession {
        fn new(side: Side, version: u32, params: TransportParameters) -> Self {
            Self {
                side,
                key: CryptoKey::for_version(version),
                state: HandshakeState::EmitInitial,
                local: params,
                remote: None,
            }
        }
    }

    impl Session for QuicSession {
        fn initial_keys(&self, _: &ConnectionId, _: Side) -> Keys {
            self.key.keys()
        }

        fn handshake_data(&self) -> Option<Box<dyn Any>> {
            self.remote.map(|params| Box::new(params) as _)
        }

        fn peer_identity(&self) -> Option<Box<dyn Any>> {
            None
        }

        fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
            None
        }

        fn early_data_accepted(&self) -> Option<bool> {
            Some(false)
        }

        #[instrument(level = "trace")]
        fn is_handshaking(&self) -> bool {
            self.remote.is_none() || self.state != HandshakeState::Done
        }

        #[instrument(level = "trace")]
        fn read_handshake(&mut self, mut buf: &[u8]) -> Result<bool, TransportError> {
            if self.remote.is_none() {
                self.remote = Some(
                    TransportParameters::read(self.side, &mut buf)
                        .expect("failed to read transport parameters"),
                );
            }
            Ok(true)
        }

        #[instrument(level = "trace")]
        fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
            Ok(self.remote)
        }

        #[instrument(level = "trace")]
        fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
            match self.state {
                HandshakeState::EmitInitial => {
                    if self.side.is_client() {
                        self.local.write(buf);
                    }
                    self.state = HandshakeState::EmitHandshake;
                    Some(self.key.keys())
                }
                HandshakeState::EmitHandshake => {
                    if self.side.is_server() {
                        self.local.write(buf);
                    }
                    self.state = HandshakeState::Done;
                    Some(self.key.keys())
                }
                HandshakeState::Done => None,
            }
        }

        fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
            Some(self.key.packet())
        }

        fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
            true
        }

        fn export_keying_material(
            &self,
            _: &mut [u8],
            _: &[u8],
            _: &[u8],
        ) -> Result<(), ExportKeyingMaterialError> {
            Ok(())
        }
    }

    #[derive(Debug)]
    pub struct CryptoConfig;

    impl ClientConfig for CryptoConfig {
        #[instrument(level = "trace")]
        fn start_session(
            self: Arc<Self>,
            version: u32,
            server_name: &str,
            params: &TransportParameters,
        ) -> Result<Box<dyn Session>, ConnectError> {
            Ok(Box::new(QuicSession::new(Side::Client, version, *params)))
        }
    }

    impl ServerConfig for CryptoConfig {
        fn initial_keys(&self, version: u32, _: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
            Ok(CryptoKey::for_version(version).keys())
        }

        fn retry_tag(&self, _: u32, _: &ConnectionId, _: &[u8]) -> [u8; 16] {
            [0u8; 16]
        }

        #[instrument(level = "trace")]
        fn start_session(
            self: Arc<Self>,
            version: u32,
            params: &TransportParameters,
        ) -> Box<dyn Session> {
            Box::new(QuicSession::new(Side::Server, version, *params))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn roundtrip(pn_bound: bool, encrypt_pn: u64, decrypt_pn: u64) -> Result<(), CryptoError> {
            let key = CryptoKey { pn_bound };
            let mut buf = vec![7u8; 8 + 32 + key.tag_len()];
            quinn_proto::crypto::PacketKey::encrypt(&key, encrypt_pn, &mut buf, 8);
            let header = buf[..8].to_vec();
            let mut payload = BytesMut::from(&buf[8..]);
            quinn_proto::crypto::PacketKey::decrypt(&key, decrypt_pn, &header, &mut payload)
        }

        #[test]
        fn legacy_checksum_ignores_packet_number() {
            // Documents the original flaw: a packet number decoded differently
            // from how it was encoded still passes authentication.
            assert!(roundtrip(false, 100, 356).is_ok());
        }

        #[test]
        fn pn_bound_checksum_rejects_shifted_packet_number() {
            assert!(roundtrip(true, 100, 100).is_ok());
            // A 1-byte truncated packet number decoded one window (+256) ahead,
            // as happens when reordering exceeds the RFC 9000 Appendix A
            // decode window, must fail authentication.
            assert!(roundtrip(true, 100, 356).is_err());
        }
    }
}

/// EasyTier custom QUIC version "ETQ1" (0x45545131, outside the reserved
/// `0x??a?a?a?a` grease pattern).
///
/// Connections negotiated on this version bind the packet integrity checksum
/// to the packet number. With the legacy checksum, a 1-byte-encoded packet
/// number that arrives re-ordered beyond the decode window (RFC 9000
/// Appendix A) is decoded as a future packet number; the checksum still
/// passes, the peer ACKs a number that was never sent, and the connection is
/// torn down with `PROTOCOL_VIOLATION("unsent packet acked")`. Binding the
/// checksum to the packet number makes such a misdecode fail authentication,
/// mirroring real QUIC where the AEAD nonce is derived from the packet
/// number.
///
/// Used by both the QUIC proxy and the quic:// tunnel. Peers that only speak
/// version 1 reject it via version negotiation, so dialers must fall back to
/// [`client_config`] on `VersionMismatch` (see [`connect_with_etq1`]).
pub const QUIC_VERSION_ETQ1: u32 = 0x45545131;

pub fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();

    config
        .max_concurrent_bidi_streams(u8::MAX.into())
        .max_concurrent_uni_streams(0u8.into())
        .keep_alive_interval(Some(Duration::from_secs(5)))
        .initial_mtu(1200)
        .min_mtu(1200)
        .enable_segmentation_offload(true)
        .congestion_controller_factory(Arc::new(BbrConfig::default()));

    Arc::new(config)
}

pub fn server_config() -> ServerConfig {
    let mut config = ServerConfig::with_crypto(Arc::new(crypto::CryptoConfig));
    config.transport_config(transport_config());
    config
}

pub fn client_config() -> ClientConfig {
    let mut config = ClientConfig::new(Arc::new(crypto::CryptoConfig));
    config.transport_config(transport_config());
    config
}

/// Client config negotiating [`QUIC_VERSION_ETQ1`], the first choice of
/// dialers that support the fallback (see [`connect_with_etq1`]).
pub fn etq1_client_config() -> ClientConfig {
    let mut config = client_config();
    config.version(QUIC_VERSION_ETQ1);
    config
}

pub(crate) fn endpoint_config_with_versions(versions: Vec<u32>) -> EndpointConfig {
    let mut config = EndpointConfig::default();
    config.max_udp_payload_size(1200).unwrap();
    config.supported_versions(versions);
    config
}

/// Endpoint config accepting both [`QUIC_VERSION_ETQ1`] and legacy version
/// 1, so new dialers negotiate ETQ1 while old peers keep working.
pub fn endpoint_config() -> EndpointConfig {
    endpoint_config_with_versions(vec![QUIC_VERSION_ETQ1, 1])
}

/// Dial `endpoint` preferring [`QUIC_VERSION_ETQ1`], falling back to legacy
/// version 1 when the remote rejects ETQ1 via version negotiation.
pub async fn connect_with_etq1(
    endpoint: &Endpoint,
    addr: SocketAddr,
    server_name: &str,
) -> anyhow::Result<Connection> {
    match endpoint
        .connect_with(etq1_client_config(), addr, server_name)
        .with_context(|| format!("failed to start connection to {addr}"))?
        .await
    {
        Ok(connection) => Ok(connection),
        Err(ConnectionError::VersionMismatch) => endpoint
            .connect_with(client_config(), addr, server_name)
            .with_context(|| format!("failed to start connection to {addr}"))?
            .await
            .with_context(|| format!("failed to connect to {addr}")),
        Err(error) => Err(error).with_context(|| format!("failed to connect to {addr}")),
    }
}
