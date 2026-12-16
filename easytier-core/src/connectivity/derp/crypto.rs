use anyhow::{Context, Result};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{AeadInPlace, KeyInit},
};
use crypto_box::SecretKey;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::Key;

pub(super) const SLOTS: usize = 8;
pub(super) const HELLO: u8 = 1;
pub(super) const OFFER: u8 = 2;
pub(super) const ACCEPT: u8 = 3;
pub(super) const DATA: u8 = 4;
pub(super) const OVERHEAD: usize = 1 + 24 + 16;

pub(super) struct Keys {
    pub slots: [SecretKey; SLOTS],
    pub addresses: [Key; SLOTS],
    discovery: XChaCha20Poly1305,
    tunnel: XChaCha20Poly1305,
    order: Key,
}

fn expand(root: &Key, label: &[u8], context: &[u8]) -> Key {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(root).expect("fixed HMAC key size");
    mac.update(label);
    mac.update(context);
    mac.finalize().into_bytes().into()
}

impl Keys {
    pub fn derive(name: &str, secret: &str) -> Result<Self> {
        let salt = Sha256::new()
            .chain_update(b"EasyTier DERP v1\0")
            .chain_update(name)
            .finalize();
        let mut root = [0; 32];
        let params = argon2::Params::new(19456, 2, 1, Some(32))
            .ok()
            .context("DERP KDF parameters")?;
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(secret.as_bytes(), &salt, &mut root)
            .ok()
            .context("DERP key derivation failed")?;
        Ok(Self::from_root(root))
    }

    pub(super) fn from_root(root: Key) -> Self {
        let slots = std::array::from_fn(|index| {
            SecretKey::from_bytes(expand(&root, b"slot", &[index as u8]))
        });
        let addresses = std::array::from_fn(|index| *slots[index].public_key().as_bytes());
        Self {
            slots,
            addresses,
            discovery: XChaCha20Poly1305::new(&expand(&root, b"discovery", &[]).into()),
            tunnel: XChaCha20Poly1305::new(&expand(&root, b"tunnel", &[]).into()),
            order: expand(&root, b"region order", &[]),
        }
    }

    pub fn region_rank(&self, id: u32) -> Key {
        expand(&self.order, b"region", &id.to_be_bytes())
    }

    fn cipher(&self, kind: u8) -> &XChaCha20Poly1305 {
        if kind == DATA {
            &self.tunnel
        } else {
            &self.discovery
        }
    }

    pub fn seal(&self, kind: u8, source: &Key, destination: &Key, data: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = rand::random();
        let mut packet = Vec::with_capacity(OVERHEAD + data.len());
        packet.push(kind);
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(data);
        let tag = self
            .cipher(kind)
            .encrypt_in_place_detached(
                &nonce.into(),
                &aad(kind, source, destination),
                &mut packet[25..],
            )
            .expect("bounded DERP packet");
        packet.extend_from_slice(&tag);
        packet
    }

    pub fn open<'a>(
        &self,
        source: &Key,
        destination: &Key,
        packet: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        if packet.len() < OVERHEAD {
            return None;
        }
        let kind = packet[0];
        let (header, payload) = packet.split_at_mut(25);
        let (data, tag) = payload.split_at_mut(payload.len() - 16);
        self.cipher(kind)
            .decrypt_in_place_detached(
                (&header[1..]).into(),
                &aad(kind, source, destination),
                data,
                (&*tag).into(),
            )
            .ok()?;
        Some(data)
    }
}

fn aad(kind: u8, source: &Key, destination: &Key) -> [u8; 65] {
    let mut bytes = [0; 65];
    bytes[0] = kind;
    bytes[1..33].copy_from_slice(source);
    bytes[33..].copy_from_slice(destination);
    bytes
}
