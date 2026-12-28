use atomic_shim::AtomicU64;
use std::collections::HashMap;
use std::sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::{anyhow, ensure};
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet, mapref::entry::Entry};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::peers::util::shrink_dashmap;
use crate::tunnel::secure_datagram::{SecureDatagramDirection, SecureDatagramSession};
use crate::{config::PeerId, packet::ZCPacket};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const ADMISSION_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PENDING_SESSIONS: usize = 256;

pub(crate) struct SessionAttempt {
    _permit: OwnedSemaphorePermit,
    revision: u64,
    started: crate::foundation::time::Instant,
    replacing: Option<Replacement>,
}

struct Replacement {
    keys: Arc<DashSet<SessionKey>>,
    key: SessionKey,
}

impl Drop for Replacement {
    fn drop(&mut self) {
        self.keys.remove(&self.key);
    }
}

pub(crate) struct PendingSession {
    attempt: SessionAttempt,
    key: SessionKey,
    protected: bool,
    session: Arc<PeerSession>,
    pub action: PeerSessionAction,
    pub initial_epoch: u32,
}

impl PendingSession {
    pub fn generation(&self) -> u32 {
        self.session.session_generation()
    }

    pub fn root_key(&self) -> Option<[u8; 32]> {
        (self.action != PeerSessionAction::Join).then(|| self.session.root_key())
    }

    fn reuse_counters(
        &mut self,
        active: &Arc<PeerSession>,
        protected: bool,
        pubkey: &[u8; 32],
    ) -> anyhow::Result<()> {
        if self.session.root_key() == active.root_key() {
            ensure!(
                active.is_valid()
                    && self.protected == protected
                    && self.generation() == active.session_generation(),
                "inconsistent active session"
            );
            active.check_binding(pubkey)?;
            active
                .datagram
                .check_session_algorithms(&self.session.datagram)?;
            self.session = active.clone();
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSessionAction {
    Join,
    Sync,
    Create,
}

#[derive(PartialEq, Clone, Eq, Hash, Debug)]
pub struct SessionKey {
    network_name: String,
    peer_id: PeerId,
}

impl SessionKey {
    pub fn new(network_name: String, peer_id: PeerId) -> Self {
        Self {
            network_name,
            peer_id,
        }
    }
}

#[derive(Clone)]
pub struct PeerSessionStore {
    sessions: Arc<DashMap<SessionKey, PeerSessionEntry>>,
    connection_sessions: Arc<DashMap<SessionKey, ConnectionSessions>>,
    permits: Arc<Semaphore>,
    inbound: Arc<Semaphore>,
    replacing: Arc<DashSet<SessionKey>>,
    revision: Arc<AtomicU64>,
    retired: Arc<DashMap<SessionKey, (u64, crate::foundation::time::Instant)>>,
}

type ConnectionSessions = HashMap<[u8; 32], ConnectionSession>;

struct ConnectionSession {
    session: Weak<PeerSession>,
    protected: bool,
}

struct PeerSessionEntry {
    session: Arc<PeerSession>,
    protected: bool,
    last_used_at: AtomicCell<Instant>,
    revision: u64,
    admin_auth: Option<[u8; 32]>,
}

impl PeerSessionEntry {
    fn new(session: Arc<PeerSession>) -> Self {
        Self {
            session,
            protected: false,
            last_used_at: AtomicCell::new(Instant::now()),
            revision: 0,
            admin_auth: None,
        }
    }

    fn touch(&self) {
        self.last_used_at.store(Instant::now());
    }
}

impl Default for PeerSessionStore {
    fn default() -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            connection_sessions: Arc::new(DashMap::new()),
            permits: Arc::new(Semaphore::new(MAX_PENDING_SESSIONS)),
            inbound: Arc::new(Semaphore::new(MAX_PENDING_SESSIONS)),
            replacing: Arc::new(DashSet::new()),
            revision: Arc::new(AtomicU64::new(0)),
            retired: Arc::new(DashMap::new()),
        }
    }
}

impl PeerSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &SessionKey) -> Option<Arc<PeerSession>> {
        let entry = self.sessions.get(key)?;
        entry.session.is_valid().then(|| {
            entry.touch();
            entry.session.clone()
        })
    }

    /// Returns a session without marking it as used.
    pub(crate) fn peek(&self, key: &SessionKey) -> Option<Arc<PeerSession>> {
        let entry = self.sessions.get(key)?;
        entry.session.is_valid().then(|| entry.session.clone())
    }

    pub(crate) fn touch(&self, key: &SessionKey) {
        if let Some(entry) = self.sessions.get(key) {
            entry.touch();
        }
    }

    pub fn generation(&self, key: &SessionKey) -> Option<u32> {
        self.sessions
            .get(key)
            .filter(|entry| entry.protected && entry.session.is_valid())
            .map(|entry| entry.session.session_generation())
    }

    pub(crate) fn reject_downgrade(&self, key: &SessionKey) -> anyhow::Result<()> {
        ensure!(
            !self.sessions.get(key).is_some_and(|entry| entry.protected),
            "peer session requires an upgraded handshake"
        );
        Ok(())
    }

    pub(crate) fn begin(&self) -> anyhow::Result<SessionAttempt> {
        self.begin_with(&self.permits)
    }

    pub(crate) fn begin_inbound(&self) -> anyhow::Result<SessionAttempt> {
        self.begin_with(&self.inbound)
    }

    fn begin_with(&self, permits: &Arc<Semaphore>) -> anyhow::Result<SessionAttempt> {
        Ok(SessionAttempt {
            _permit: permits.clone().try_acquire_owned()?,
            started: crate::foundation::time::Instant::now(),
            revision: self.revision.load(Ordering::Acquire),
            replacing: None,
        })
    }

    fn next_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn check_attempt(
        &self,
        attempt: &SessionAttempt,
        key: &SessionKey,
        current: Option<&PeerSessionEntry>,
        protected: bool,
    ) -> anyhow::Result<()> {
        ensure!(
            protected || !current.is_some_and(|entry| entry.protected),
            "peer session requires an upgraded handshake"
        );
        ensure!(
            attempt.started.elapsed() < ADMISSION_TIMEOUT,
            "expired session attempt"
        );
        let revision = current
            .map(|entry| entry.revision)
            .or_else(|| self.retired.get(key).map(|entry| entry.0))
            .unwrap_or_default();
        ensure!(revision <= attempt.revision, "stale session attempt");
        Ok(())
    }

    // The caller holds the sessions entry for this key and must remove it.
    fn retire(&self, key: &SessionKey, entry: &PeerSessionEntry) {
        entry.session.invalidate();
        self.retired.insert(
            key.clone(),
            (
                self.next_revision(),
                crate::foundation::time::Instant::now(),
            ),
        );
    }

    pub fn evict_unused_sessions(&self) {
        self.evict_unused_sessions_idle(SESSION_IDLE_TIMEOUT);
    }

    pub fn evict_unused_sessions_idle(&self, idle: Duration) {
        let now = Instant::now();
        self.retired
            .retain(|_, (_, time)| time.elapsed() < ADMISSION_TIMEOUT);
        self.sessions.retain(|key, entry| {
            let keep = self.replacing.contains(key)
                || entry.session.is_valid()
                    && (Arc::strong_count(&entry.session) > 1
                        || now.saturating_duration_since(entry.last_used_at.load()) < idle);
            if !keep {
                self.retire(key, entry);
            }
            keep
        });
        self.connection_sessions.retain(|_, sessions| {
            sessions.retain(|_, entry| entry.session.strong_count() > 0);
            !sessions.is_empty()
        });
        shrink_dashmap(&self.sessions, None);
        shrink_dashmap(&self.connection_sessions, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_responder(
        &self,
        attempt: SessionAttempt,
        key: SessionKey,
        a_session_generation: Option<u32>,
        send_algorithm: String,
        recv_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
        new_network: bool,
        protected: bool,
    ) -> anyhow::Result<PendingSession> {
        let current = self.sessions.get(&key);
        self.check_attempt(&attempt, &key, current.as_deref(), protected)?;
        ensure!(
            !protected || peer_static_pubkey.is_some(),
            "protected handshake needs a key"
        );
        if let (Some(entry), Some(pubkey)) = (&current, peer_static_pubkey) {
            entry.session.check_binding(&pubkey)?;
        }
        let generation = current.as_ref().map_or(1, |entry| {
            entry.session.session_generation().wrapping_add(1)
        });
        let (session, action, initial_epoch) = if let Some(entry) = current.filter(|entry| {
            !new_network && entry.protected == protected && entry.session.is_valid()
        }) {
            let session = entry.session.clone();
            session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
            if a_session_generation == Some(session.session_generation()) {
                (session, PeerSessionAction::Join, 0)
            } else {
                let epoch = session.next_sync_epoch();
                (session, PeerSessionAction::Sync, epoch)
            }
        } else {
            let session = PeerSession::new(
                key.peer_id,
                PeerSession::new_root_key(),
                generation,
                0,
                send_algorithm,
                recv_algorithm,
                peer_static_pubkey,
            );
            (Arc::new(session), PeerSessionAction::Create, 0)
        };
        Ok(PendingSession {
            attempt,
            key,
            protected,
            session,
            action,
            initial_epoch,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_initiator(
        &self,
        attempt: SessionAttempt,
        key: SessionKey,
        action: PeerSessionAction,
        b_session_generation: u32,
        root_key_32: Option<[u8; 32]>,
        initial_epoch: u32,
        send_algorithm: String,
        recv_algorithm: String,
        peer_static_pubkey: [u8; 32],
        protected: bool,
    ) -> anyhow::Result<PendingSession> {
        let current = self.sessions.get(&key);
        self.check_attempt(&attempt, &key, current.as_deref(), protected)?;
        if let Some(entry) = &current {
            entry.session.check_binding(&peer_static_pubkey)?;
            if protected && !entry.protected {
                ensure!(
                    root_key_32.is_some_and(|root| root != entry.session.root_key()),
                    "upgrade requires a new root"
                );
            }
        }
        let existing = current
            .filter(|entry| entry.protected == protected && entry.session.is_valid())
            .map(|entry| entry.session.clone());
        if let Some(session) = &existing {
            session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
        }
        let session = match (action, root_key_32) {
            (PeerSessionAction::Join, None) => {
                let session = existing.ok_or_else(|| anyhow!("no local session for JOIN"))?;
                ensure!(
                    session.session_generation() == b_session_generation,
                    "JOIN generation mismatch"
                );
                session
            }
            (PeerSessionAction::Sync | PeerSessionAction::Create, Some(root)) => {
                if let Some(session) = existing.filter(|session| session.root_key() == root) {
                    ensure!(
                        action == PeerSessionAction::Sync
                            && session.session_generation() == b_session_generation,
                        "unexpected root reuse"
                    );
                    session
                } else {
                    Arc::new(PeerSession::new(
                        key.peer_id,
                        root,
                        b_session_generation,
                        initial_epoch,
                        send_algorithm,
                        recv_algorithm,
                        Some(peer_static_pubkey),
                    ))
                }
            }
            _ => return Err(anyhow!("invalid root for session action")),
        };
        Ok(PendingSession {
            attempt,
            key,
            protected,
            session,
            action,
            initial_epoch,
        })
    }

    pub(crate) fn reserve(&self, pending: &mut PendingSession) -> anyhow::Result<()> {
        let slot = self.sessions.entry(pending.key.clone());
        let current = match &slot {
            Entry::Occupied(entry) => Some(entry.get()),
            Entry::Vacant(_) => None,
        };
        self.check_attempt(&pending.attempt, &pending.key, current, pending.protected)?;
        ensure!(pending.session.is_valid(), "invalidated session");
        if current.is_some_and(|entry| Arc::ptr_eq(&entry.session, &pending.session)) {
            ensure!(
                !self.replacing.contains(&pending.key),
                "session replacement in progress"
            );
        } else {
            ensure!(
                self.replacing.insert(pending.key.clone()),
                "session replacement in progress"
            );
            pending.attempt.replacing = Some(Replacement {
                keys: self.replacing.clone(),
                key: pending.key.clone(),
            });
        }
        Ok(())
    }

    pub(crate) fn reserve_relay_responder(
        &self,
        pending: &mut PendingSession,
        pubkey: &[u8; 32],
    ) -> anyhow::Result<()> {
        self.reserve(pending)?;
        if pending.attempt.replacing.is_some()
            && let Entry::Vacant(_slot) = self.sessions.entry(pending.key.clone())
            && let Some((active, protected)) = self.connection_session(pending, pubkey)?
            && active.is_valid()
            && protected == pending.protected
            && active.check_binding(pubkey).is_ok()
            && active
                .datagram
                .check_session_algorithms(&pending.session.datagram)
                .is_ok()
        {
            pending.initial_epoch = active.next_sync_epoch();
            pending.action = PeerSessionAction::Sync;
            pending.session = active;
        }
        Ok(())
    }

    pub(crate) fn before_send<T>(
        &self,
        pending: &PendingSession,
        send: impl FnOnce(Option<[u8; 32]>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let slot = self.sessions.entry(pending.key.clone());
        let current = match &slot {
            Entry::Occupied(entry) => Some(entry.get()),
            Entry::Vacant(_) => None,
        };
        self.check_attempt(&pending.attempt, &pending.key, current, pending.protected)?;
        ensure!(
            pending.attempt.replacing.is_some() || !self.replacing.contains(&pending.key),
            "session replacement in progress"
        );
        ensure!(pending.session.is_valid(), "invalidated session");
        send(current.and_then(|entry| entry.admin_auth))
    }

    /// Admits a connection to an unverified peer without publishing its session.
    ///
    /// A shared session may already exist, for example when the trust that
    /// verified the peer expired while it was offline. Only a peer that proved
    /// the key bound to that session is admitted. It joins the shared session if
    /// both sides still use its root. Otherwise the peer has abandoned that
    /// root, so the shared session is retired and its slot is left empty.
    pub(crate) fn connection_only(
        &self,
        mut pending: PendingSession,
        pubkey: [u8; 32],
    ) -> anyhow::Result<Arc<PeerSession>> {
        let slot = self.sessions.entry(pending.key.clone());
        let current = match &slot {
            Entry::Occupied(entry) => Some(entry.get()),
            Entry::Vacant(_) => None,
        };
        ensure!(
            current.is_none_or(|entry| entry.session.check_binding(&pubkey).is_ok()),
            "unverified connection cannot replace a shared session"
        );
        self.check_attempt(&pending.attempt, &pending.key, current, pending.protected)?;
        ensure!(
            pending.attempt.replacing.is_some() || !self.replacing.contains(&pending.key),
            "session replacement in progress"
        );
        ensure!(pending.session.is_valid(), "invalidated session");
        pending
            .session
            .check_or_set_peer_static_pubkey(Some(pubkey))?;
        if let Some(entry) = current
            && Arc::ptr_eq(&entry.session, &pending.session)
        {
            entry.touch();
            return Ok(pending.session);
        }

        let previous = self.connection_session(&pending, &pubkey)?;
        if let Some((active, protected)) = &previous {
            pending.reuse_counters(active, *protected, &pubkey)?;
        }
        let session = pending.session;
        self.connection_sessions
            .entry(pending.key.clone())
            .or_default()
            .insert(
                pubkey,
                ConnectionSession {
                    session: Arc::downgrade(&session),
                    protected: pending.protected,
                },
            );
        if let Some((previous, _)) = previous
            && !Arc::ptr_eq(&previous, &session)
        {
            previous.invalidate();
        }
        if let Entry::Occupied(entry) = slot {
            self.retire(&pending.key, entry.get());
            entry.remove();
        }
        Ok(session)
    }

    // Only admission uses this index, while holding the matching sessions entry.
    fn connection_session(
        &self,
        pending: &PendingSession,
        pubkey: &[u8; 32],
    ) -> anyhow::Result<Option<(Arc<PeerSession>, bool)>> {
        let Some(sessions) = self.connection_sessions.get(&pending.key) else {
            return Ok(None);
        };
        let root = pending.session.root_key();
        let mut previous = None;
        for (key, entry) in sessions.iter() {
            let Some(session) = entry.session.upgrade() else {
                continue;
            };
            if key == pubkey {
                previous = Some((session, entry.protected));
            } else {
                ensure!(
                    session.root_key() != root,
                    "root belongs to a different peer key"
                );
            }
        }
        Ok(previous)
    }

    pub(crate) fn commit(
        &self,
        mut pending: PendingSession,
        pubkey: [u8; 32],
        authorize: impl FnOnce() -> anyhow::Result<Option<[u8; 32]>>,
    ) -> anyhow::Result<Arc<PeerSession>> {
        let slot = self.sessions.entry(pending.key.clone());
        let current = match &slot {
            Entry::Occupied(entry) => Some(entry.get()),
            Entry::Vacant(_) => None,
        };
        self.check_attempt(&pending.attempt, &pending.key, current, pending.protected)?;
        ensure!(
            pending.attempt.replacing.is_some() || !self.replacing.contains(&pending.key),
            "session replacement in progress"
        );
        ensure!(pending.session.is_valid(), "invalidated session");
        let admin_auth = authorize()?;
        pending
            .session
            .check_or_set_peer_static_pubkey(Some(pubkey))?;

        let previous = self.connection_session(&pending, &pubkey)?;
        if let Some((active, protected)) = &previous {
            pending.reuse_counters(active, *protected, &pubkey)?;
        }
        let PendingSession {
            session, protected, ..
        } = pending;
        let mut replacement = PeerSessionEntry::new(session.clone());
        replacement.protected = protected;
        replacement.admin_auth = admin_auth;
        let _entry = match slot {
            Entry::Occupied(mut entry) => {
                if Arc::ptr_eq(&entry.get().session, &session) {
                    entry.get().touch();
                    if admin_auth.is_some() {
                        entry.get_mut().admin_auth = admin_auth;
                    }
                } else {
                    entry.get().session.invalidate();
                    replacement.revision = self.next_revision();
                    entry.insert(replacement);
                }
                entry.into_ref()
            }
            Entry::Vacant(entry) => {
                replacement.revision = self.next_revision();
                entry.insert(replacement)
            }
        };
        if let Some((previous, _)) = previous {
            self.connection_sessions
                .remove_if_mut(&pending.key, |_, sessions| {
                    sessions.remove(&pubkey);
                    sessions.is_empty()
                });
            if !Arc::ptr_eq(&previous, &session) {
                previous.invalidate();
            }
        }
        Ok(session)
    }
}

pub struct PeerSession {
    peer_id: PeerId,
    peer_static_pubkey: RwLock<Option<[u8; 32]>>,
    datagram: SecureDatagramSession,
    invalidated: AtomicBool,
    retirement: CancellationToken,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_id", &self.peer_id)
            .field("peer_static_pubkey", &self.peer_static_pubkey)
            .field("generation", &self.session_generation())
            .finish()
    }
}

impl PeerSession {
    pub fn new(
        peer_id: PeerId,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        send_cipher_algorithm: String,
        recv_cipher_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Self {
        Self {
            peer_id,
            peer_static_pubkey: RwLock::new(peer_static_pubkey),
            datagram: SecureDatagramSession::new(
                root_key,
                session_generation,
                initial_epoch,
                send_cipher_algorithm,
                recv_cipher_algorithm,
            ),
            invalidated: AtomicBool::new(false),
            retirement: CancellationToken::new(),
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Relaxed);
        self.datagram.invalidate();
        self.retirement.cancel();
    }

    pub(super) async fn retired(&self) {
        self.retirement.cancelled().await;
    }

    pub fn is_valid(&self) -> bool {
        !self.invalidated.load(Ordering::Relaxed) && self.datagram.is_valid()
    }

    pub fn session_generation(&self) -> u32 {
        self.datagram.session_generation()
    }

    pub fn root_key(&self) -> [u8; 32] {
        self.datagram.root_key()
    }

    pub fn new_root_key() -> [u8; 32] {
        SecureDatagramSession::new_root_key()
    }

    pub fn next_sync_epoch(&self) -> u32 {
        self.datagram.next_sync_epoch()
    }

    pub fn check_encrypt_algo_same(
        &self,
        send_algorithm: &str,
        recv_algorithm: &str,
    ) -> Result<(), anyhow::Error> {
        self.datagram
            .check_encrypt_algo_same(send_algorithm, recv_algorithm)
    }

    pub fn check_binding(&self, pubkey: &[u8]) -> anyhow::Result<()> {
        ensure!(
            self.peer_static_pubkey
                .read()
                .unwrap()
                .as_ref()
                .is_some_and(|bound| bound == pubkey),
            "missing or mismatched peer static pubkey"
        );
        Ok(())
    }

    fn check_or_set_peer_static_pubkey(
        &self,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<(), anyhow::Error> {
        let Some(peer_static_pubkey) = peer_static_pubkey else {
            return Ok(());
        };
        let mut guard = self.peer_static_pubkey.write().unwrap();
        if let Some(existing) = *guard {
            if existing != peer_static_pubkey {
                return Err(anyhow!("peer static pubkey mismatch"));
            }
            return Ok(());
        }
        *guard = Some(peer_static_pubkey);
        Ok(())
    }

    pub fn sync_root_key(
        &self,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        preserve_rx_grace: bool,
    ) {
        self.datagram.sync_root_key(
            root_key,
            session_generation,
            initial_epoch,
            preserve_rx_grace,
        );
    }

    pub fn dir_for_sender(
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
    ) -> SecureDatagramDirection {
        if sender_peer_id < receiver_peer_id {
            SecureDatagramDirection::AToB
        } else {
            SecureDatagramDirection::BToA
        }
    }

    pub fn encrypt_payload(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        self.datagram
            .encrypt_payload(Self::dir_for_sender(sender_peer_id, receiver_peer_id), pkt)
    }

    pub fn decrypt_payload(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        ciphertext_with_tail: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        self.datagram.decrypt_payload(
            Self::dir_for_sender(sender_peer_id, receiver_peer_id),
            ciphertext_with_tail,
        )
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::*;

    impl PeerSessionStore {
        #[doc(hidden)]
        pub(crate) fn contains_valid(&self, key: &SessionKey) -> bool {
            self.sessions
                .get(key)
                .is_some_and(|entry| entry.session.is_valid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        store: &PeerSessionStore,
        key: &SessionKey,
        public: [u8; 32],
    ) -> anyhow::Result<PendingSession> {
        store.prepare_responder(
            store.begin()?,
            key.clone(),
            None,
            "aes-gcm".into(),
            "aes-gcm".into(),
            Some(public),
            false,
            true,
        )
    }

    fn admit_private(
        store: &PeerSessionStore,
        key: &SessionKey,
        public: [u8; 32],
        root: [u8; 32],
    ) -> Arc<PeerSession> {
        let mut pending = store
            .prepare_initiator(
                store.begin().unwrap(),
                key.clone(),
                PeerSessionAction::Create,
                1,
                Some(root),
                0,
                "aes-gcm".into(),
                "aes-gcm".into(),
                public,
                true,
            )
            .unwrap();
        store.reserve(&mut pending).unwrap();
        store.connection_only(pending, public).unwrap()
    }

    #[test]
    fn relay_reservation_sees_private_session_admitted_after_prepare() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let mut pending = candidate(&store, &key, public).unwrap();
        assert_eq!(pending.action, PeerSessionAction::Create);
        let active = admit_private(&store, &key, public, [2; 32]);
        store
            .reserve_relay_responder(&mut pending, &public)
            .unwrap();
        assert_eq!(pending.action, PeerSessionAction::Sync);
        assert!(Arc::ptr_eq(&pending.session, &active));
        assert!(pending.root_key() == Some(active.root_key()));
        assert_eq!(pending.initial_epoch, active.next_sync_epoch());
        let published = store.commit(pending, public, || Ok(None)).unwrap();
        assert!(Arc::ptr_eq(&published, &active));
        assert!(active.is_valid());
    }

    #[test]
    fn relay_reservation_skips_incompatible_private_sessions() {
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        for (remote, protected, send, recv, expired) in [
            ([8; 32], true, "aes-gcm", "aes-gcm", false),
            (public, false, "aes-gcm", "aes-gcm", false),
            (public, true, "aes-256-gcm", "aes-gcm", false),
            (public, true, "aes-gcm", "aes-256-gcm", false),
            (public, true, "aes-gcm", "aes-gcm", true),
        ] {
            let store = PeerSessionStore::new();
            let active = admit_private(&store, &key, public, [2; 32]);
            if expired {
                active.invalidate();
            }
            let mut pending = store
                .prepare_responder(
                    store.begin().unwrap(),
                    key.clone(),
                    None,
                    send.into(),
                    recv.into(),
                    Some(remote),
                    false,
                    protected,
                )
                .unwrap();
            let candidate = pending.session.clone();
            store
                .reserve_relay_responder(&mut pending, &remote)
                .unwrap();
            assert_eq!(pending.action, PeerSessionAction::Create);
            assert!(Arc::ptr_eq(&pending.session, &candidate));
        }
    }

    #[test]
    fn direct_responder_does_not_select_a_private_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let active = admit_private(&store, &key, public, [2; 32]);
        let mut pending = candidate(&store, &key, public).unwrap();
        store.reserve(&mut pending).unwrap();
        assert_eq!(pending.action, PeerSessionAction::Create);
        assert!(pending.root_key() != Some(active.root_key()));
    }

    #[test]
    fn repeated_private_admission_reuses_the_live_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let root = [2; 32];
        let active = admit_private(&store, &key, public, root);
        let reconnect = admit_private(&store, &key, public, root);
        assert!(Arc::ptr_eq(&active, &reconnect));
        assert!(store.get(&key).is_none());
        assert!(store.generation(&key).is_none());
        assert!(store.reject_downgrade(&key).is_ok());

        drop(active);
        drop(reconnect);
        store.evict_unused_sessions();
        assert!(store.connection_sessions.is_empty());
    }

    #[test]
    fn unverified_reconnect_joins_the_shared_session_of_the_same_key() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let first = candidate(&store, &key, public).unwrap();
        let shared = store.commit(first, public, || Ok(Some([1; 32]))).unwrap();
        for (action, root) in [
            (PeerSessionAction::Sync, Some(shared.root_key())),
            (PeerSessionAction::Join, None),
        ] {
            let reconnect = |remote| {
                let mut pending = store.prepare_initiator(
                    store.begin()?,
                    key.clone(),
                    action,
                    shared.session_generation(),
                    root,
                    1,
                    "aes-gcm".into(),
                    "aes-gcm".into(),
                    public,
                    true,
                )?;
                store.reserve(&mut pending)?;
                store.connection_only(pending, remote)
            };
            let error = reconnect([8; 32]).unwrap_err().to_string();
            assert!(error.contains("cannot replace a shared session"));
            assert!(shared.is_valid());

            assert!(Arc::ptr_eq(&reconnect(public).unwrap(), &shared));
            assert!(Arc::ptr_eq(&store.get(&key).unwrap(), &shared));
            assert_eq!(store.sessions.get(&key).unwrap().admin_auth, Some([1; 32]));
        }
        assert!(store.connection_sessions.is_empty());
    }

    #[test]
    fn unverified_reconnect_retires_a_shared_session_abandoned_by_the_same_key() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let first = candidate(&store, &key, public).unwrap();
        let shared = store.commit(first, public, || Ok(None)).unwrap();
        let late = store.begin().unwrap();
        let reconnect = |remote, protected| {
            let mut pending = store.prepare_initiator(
                store.begin()?,
                key.clone(),
                PeerSessionAction::Create,
                1,
                Some([2; 32]),
                0,
                "aes-gcm".into(),
                "aes-gcm".into(),
                public,
                protected,
            )?;
            store.reserve(&mut pending)?;
            store.connection_only(pending, remote)
        };
        assert!(reconnect([8; 32], true).is_err());
        assert!(reconnect(public, false).is_err());
        assert!(shared.is_valid());
        assert!(Arc::ptr_eq(&store.get(&key).unwrap(), &shared));

        let active = reconnect(public, true).unwrap();
        assert!(active.is_valid());
        assert!(!shared.is_valid());
        assert!(store.get(&key).is_none());
        let error = store.check_attempt(&late, &key, None, true).unwrap_err();
        assert_eq!(error.to_string(), "stale session attempt");
    }

    #[test]
    fn private_sessions_with_the_same_peer_id_keep_distinct_peer_keys() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let first = admit_private(&store, &key, public, [2; 32]);
        let other = admit_private(&store, &key, [8; 32], [3; 32]);
        assert!(first.is_valid());
        assert!(other.is_valid());

        let next = candidate(&store, &key, public).unwrap();
        store.commit(next, public, || Ok(None)).unwrap();
        assert!(!first.is_valid());
        assert!(other.is_valid());
    }

    #[test]
    fn only_successful_root_replacement_retires_a_private_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let active = admit_private(&store, &key, public, [2; 32]);
        let rejected = candidate(&store, &key, public).unwrap();
        assert!(rejected.root_key() != Some(active.root_key()));
        assert!(
            store
                .commit(rejected, public, || anyhow::bail!("revoked"))
                .is_err()
        );
        assert!(active.is_valid());
        assert!(store.get(&key).is_none());

        let next = candidate(&store, &key, public).unwrap();
        let published = store.commit(next, public, || Ok(None)).unwrap();
        assert!(published.root_key() != active.root_key());
        assert!(!active.is_valid());
        assert!(Arc::ptr_eq(&published, &store.get(&key).unwrap()));
    }

    #[test]
    fn conflicting_same_root_metadata_cannot_publish_a_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let root = [2; 32];
        let active = admit_private(&store, &key, public, root);

        for (key_bytes, generation, send, recv, protected) in [
            ([8; 32], 1, "aes-gcm", "aes-gcm", true),
            (public, 2, "aes-gcm", "aes-gcm", true),
            (public, 1, "aes-256-gcm", "aes-gcm", true),
            (public, 1, "aes-gcm", "aes-256-gcm", true),
            (public, 1, "aes-gcm", "aes-gcm", false),
        ] {
            let pending = store
                .prepare_initiator(
                    store.begin().unwrap(),
                    key.clone(),
                    PeerSessionAction::Sync,
                    generation,
                    Some(root),
                    1,
                    send.into(),
                    recv.into(),
                    key_bytes,
                    protected,
                )
                .unwrap();
            assert!(store.commit(pending, key_bytes, || Ok(None)).is_err());
            assert!(active.is_valid());
            assert!(store.get(&key).is_none());
            assert!(store.reject_downgrade(&key).is_ok());
        }
    }

    #[test]
    fn upgrade_rotates_even_on_join_and_fences_in_flight_results() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 9);
        let public = [7; 32];
        let legacy = || {
            store.prepare_responder(
                store.begin()?,
                key.clone(),
                None,
                "aes-gcm".into(),
                "aes-gcm".into(),
                None,
                false,
                false,
            )
        };
        let cached = store
            .commit(legacy().unwrap(), public, || Ok(None))
            .unwrap();
        assert!(store.generation(&key).is_none());
        let in_flight = legacy().unwrap();
        let no_hint = store.begin().unwrap();
        let upgrade = || {
            store.prepare_responder(
                store.begin()?,
                key.clone(),
                Some(cached.session_generation()),
                "aes-gcm".into(),
                "aes-gcm".into(),
                Some(public),
                false,
                true,
            )
        };
        let rejected = upgrade().unwrap();
        assert!(
            store
                .commit(rejected, public, || anyhow::bail!("not admitted"))
                .is_err()
        );
        let pending = upgrade().unwrap();
        assert_eq!(pending.action, PeerSessionAction::Create);
        assert!(pending.root_key() != Some(cached.root_key()));
        assert!(cached.is_valid());
        assert!(store.reject_downgrade(&key).is_ok());
        let current = store.commit(pending, public, || Ok(None)).unwrap();
        assert!(!cached.is_valid());
        assert!(store.before_send(&in_flight, |_| Ok(())).is_err());
        assert!(store.commit(in_flight, public, || Ok(None)).is_err());
        assert!(legacy().is_err());
        assert!(
            store
                .prepare_initiator(
                    no_hint,
                    key.clone(),
                    PeerSessionAction::Create,
                    1,
                    Some(cached.root_key()),
                    0,
                    "aes-gcm".into(),
                    "aes-gcm".into(),
                    public,
                    false
                )
                .is_err()
        );
        assert!(Arc::ptr_eq(&current, &store.get(&key).unwrap()));
        assert!(
            store
                .reject_downgrade(&SessionKey::new("mesh".into(), 10))
                .is_ok()
        );
        assert!(
            store
                .reject_downgrade(&SessionKey::new("other".into(), 9))
                .is_ok()
        );
        let old_attempt = store.begin().unwrap();
        let root = current.root_key();
        drop(current);
        store.evict_unused_sessions_idle(Duration::ZERO);
        assert!(store.reject_downgrade(&key).is_ok());
        assert!(
            store
                .prepare_initiator(
                    old_attempt,
                    key.clone(),
                    PeerSessionAction::Sync,
                    2,
                    Some(root),
                    1,
                    "aes-gcm".into(),
                    "aes-gcm".into(),
                    public,
                    true
                )
                .is_err()
        );
        assert!(legacy().unwrap().root_key() != Some(root));
    }

    #[test]
    fn initiator_cannot_upgrade_by_reusing_a_legacy_root() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".into(), 2);
        let public = [4; 32];
        let prepare = |action, root, protected| {
            store.prepare_initiator(
                store.begin()?,
                key.clone(),
                action,
                1,
                root,
                0,
                "aes-gcm".into(),
                "aes-gcm".into(),
                public,
                protected,
            )
        };
        let first = prepare(PeerSessionAction::Create, Some([8; 32]), false).unwrap();
        let legacy = store.commit(first, public, || Ok(None)).unwrap();
        assert!(prepare(PeerSessionAction::Join, None, true).is_err());
        assert!(prepare(PeerSessionAction::Sync, Some(legacy.root_key()), true).is_err());
        let upgrade = prepare(PeerSessionAction::Create, Some([9; 32]), true).unwrap();
        store.commit(upgrade, public, || Ok(None)).unwrap();
        assert!(!legacy.is_valid());
        assert!(prepare(PeerSessionAction::Join, None, false).is_err());
        assert!(prepare(PeerSessionAction::Sync, Some([8; 32]), false).is_err());
        assert!(prepare(PeerSessionAction::Create, Some([7; 32]), false).is_err());
    }

    #[test]
    fn candidate_is_private_and_can_only_replace_its_snapshot() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("mesh".into(), 20);
        let public = [7; 32];
        let rejected = candidate(&store, &key, public).unwrap();
        let discarded = rejected.root_key();
        assert!(store.get(&key).is_none());
        assert!(
            store
                .commit(rejected, public, || anyhow::bail!("revoked"))
                .is_err()
        );
        assert!(store.get(&key).is_none());
        let first = candidate(&store, &key, public).unwrap();
        let late = candidate(&store, &key, public).unwrap();
        let retired = candidate(&store, &key, public).unwrap();
        assert!(first.root_key() != discarded && first.root_key() != late.root_key());
        let live = store.commit(first, public, || Ok(None)).unwrap();
        assert!(store.before_send(&late, |_| Ok(())).is_err());
        assert!(store.commit(late, public, || Ok(None)).is_err());
        assert!(Arc::ptr_eq(&store.get(&key).unwrap(), &live));
        drop(live);
        store.evict_unused_sessions_idle(Duration::ZERO);
        assert!(store.commit(retired, public, || Ok(None)).is_err());
        assert!(store.get(&key).is_none());
        assert_eq!(store.permits.available_permits(), MAX_PENDING_SESSIONS);
    }

    #[tokio::test(start_paused = true)]
    async fn session_limits_cover_timeout_cancellation_and_commit() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".into(), 42);
        let public = [5; 32];
        let blocked = store
            .permits
            .clone()
            .try_acquire_many_owned(MAX_PENDING_SESSIONS as u32 - 1)
            .unwrap();
        let pending = candidate(&store, &key, public).unwrap();
        assert!(store.begin().is_err());
        tokio::time::advance(ADMISSION_TIMEOUT).await;
        assert!(store.commit(pending, public, || Ok(None)).is_err());
        let pending = candidate(&store, &key, public).unwrap();
        let task = tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(pending);
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(store.get(&key).is_none());
        drop(blocked);
        assert_eq!(store.permits.available_permits(), MAX_PENDING_SESSIONS);
    }

    #[test]
    fn sync_requires_an_existing_key_and_does_not_touch_the_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".into(), 7);
        let public = [3; 32];
        let first = candidate(&store, &key, public).unwrap();
        let live = store.commit(first, public, || Ok(None)).unwrap();
        let last_used = store.sessions.get(&key).unwrap().last_used_at.load();
        let sync = candidate(&store, &key, public).unwrap();
        assert_eq!(sync.action, PeerSessionAction::Sync);
        assert!(sync.root_key() == Some(live.root_key()));
        assert!(candidate(&store, &key, [4; 32]).is_err());
        assert_eq!(
            store.sessions.get(&key).unwrap().last_used_at.load(),
            last_used
        );
        *live.peer_static_pubkey.write().unwrap() = None;
        assert!(candidate(&store, &key, public).is_err());
        assert!(live.peer_static_pubkey.read().unwrap().is_none());
    }

    impl PeerSessionStore {
        fn insert_session(&self, key: SessionKey, session: Arc<PeerSession>) {
            self.sessions.insert(key, PeerSessionEntry::new(session));
        }
    }

    #[test]
    #[cfg(all(
        any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        ),
        any(
            feature = "chacha20",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )
    ))]
    fn peer_session_supports_asymmetric_algorithms() {
        let a: PeerId = 10;
        let b: PeerId = 20;
        let root_key = PeerSession::new_root_key();
        let generation = 1u32;
        let initial_epoch = 0u32;

        let sa = PeerSession::new(
            b,
            root_key,
            generation,
            initial_epoch,
            "aes-256-gcm".to_string(),
            "chacha20-poly1305".to_string(),
            None,
        );
        let sb = PeerSession::new(
            a,
            root_key,
            generation,
            initial_epoch,
            "chacha20-poly1305".to_string(),
            "aes-256-gcm".to_string(),
            None,
        );

        let plaintext1 = b"hello from a";
        let mut pkt1 = ZCPacket::new_with_payload(plaintext1);
        pkt1.fill_peer_manager_hdr(a as u32, b as u32, 0);
        sa.encrypt_payload(a, b, &mut pkt1).unwrap();
        sb.decrypt_payload(a, b, &mut pkt1).unwrap();
        assert_eq!(pkt1.payload(), plaintext1);

        let plaintext2 = b"hello from b";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext2);
        pkt2.fill_peer_manager_hdr(b as u32, a as u32, 0);
        sb.encrypt_payload(b, a, &mut pkt2).unwrap();
        sa.decrypt_payload(b, a, &mut pkt2).unwrap();
        assert_eq!(pkt2.payload(), plaintext2);
    }

    #[test]
    fn peer_session_store_keeps_recent_session_without_external_refs() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        assert!(store.get(&key).is_some());
        store.evict_unused_sessions();

        assert!(
            store.get(&key).is_some(),
            "recent relay sessions should survive the periodic GC"
        );
    }

    #[test]
    fn peer_session_store_evicts_idle_session_without_external_refs() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        store.evict_unused_sessions_idle(Duration::from_millis(0));

        assert!(
            store.get(&key).is_none(),
            "idle sessions without external users should still be collected"
        );
    }

    #[test]
    fn peer_session_store_evicts_invalid_recent_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        let session = store.get(&key).unwrap();
        session.invalidate();
        drop(session);
        store.evict_unused_sessions();

        assert!(
            !store.sessions.contains_key(&key),
            "invalid sessions should not be kept by recent activity"
        );
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn contains_valid_does_not_refresh_session_activity() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);
        let last_used_at = store.sessions.get(&key).unwrap().last_used_at.load();

        assert!(store.contains_valid(&key));

        assert_eq!(
            store.sessions.get(&key).unwrap().last_used_at.load(),
            last_used_at
        );
    }
}
