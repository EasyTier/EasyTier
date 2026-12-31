use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    config::toml::ManagedCredentialConfig,
    proto::peer_rpc::{TrustedCredentialPubkey, TrustedCredentialPubkeyProof},
};

fn default_true() -> bool {
    true
}

fn deserialize_optional_secret<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.filter(|secret| !secret.is_empty()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    LocalGenerated,
    ConfigManaged,
    DynamicPubkeyLease,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPubkeyRegisterOptions {
    pub credential_id: String,
    pub public_key: [u8; 32],
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub expiry_unix: i64,
    pub reusable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPubkeyRenewOptions {
    pub credential_id: String,
    pub public_key: [u8; 32],
    pub groups: Vec<String>,
    pub allow_relay: Option<bool>,
    pub allowed_proxy_cidrs: Option<Vec<String>>,
    pub expiry_unix: i64,
    pub reusable: Option<bool>,
}

fn validate_pubkey_lease_expiry(expiry_unix: i64, now: i64) -> Result<(), String> {
    if expiry_unix == i64::MAX {
        return Err("expiry_unix must be finite (< i64::MAX)".to_string());
    }
    if expiry_unix <= now {
        return Err("expiry_unix must be in the future".to_string());
    }
    Ok(())
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[derive(Debug, Clone)]
pub struct CredentialCreateOptions {
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub ttl: Duration,
    pub credential_id: Option<String>,
    pub reusable: bool,
}

#[derive(Debug, Clone)]
pub struct CredentialUpsertOptions {
    pub credential_id: String,
    pub credential_secret: String,
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub expiry_unix: i64,
    pub reusable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CredentialGrant {
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    reusable: bool,
}

#[derive(Debug)]
struct InvalidAllowedProxyCidr(String);

impl std::fmt::Display for InvalidAllowedProxyCidr {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid allowed_proxy_cidr: {}", self.0)
    }
}

impl CredentialGrant {
    fn new(
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        reusable: bool,
    ) -> Result<Self, InvalidAllowedProxyCidr> {
        let mut grant = Self {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            reusable,
        };
        grant.normalize()?;
        Ok(grant)
    }

    fn normalize(&mut self) -> Result<(), InvalidAllowedProxyCidr> {
        for cidr in &mut self.allowed_proxy_cidrs {
            let normalized = cidr.trim().to_owned();
            normalized
                .parse::<cidr::IpCidr>()
                .map_err(|_| InvalidAllowedProxyCidr(normalized.clone()))?;
            *cidr = normalized;
        }
        Ok(())
    }

    fn for_attached_peer(groups: Vec<String>) -> Self {
        Self {
            groups,
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            reusable: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CredentialEntry {
    pubkey: String,
    #[serde(
        default,
        rename = "secret",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_secret"
    )]
    private_key: Option<String>,
    #[serde(flatten)]
    grant: CredentialGrant,
    expiry_unix: i64,
    created_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<CredentialSource>,
}

impl CredentialEntry {
    pub(crate) fn effective_source(&self) -> CredentialSource {
        match self.source {
            Some(source) => source,
            None => {
                if self.private_key.is_some() {
                    CredentialSource::LocalGenerated
                } else {
                    CredentialSource::DynamicPubkeyLease
                }
            }
        }
    }

    fn is_active_at(&self, now: i64) -> bool {
        self.expiry_unix > now
    }

    fn to_trusted_credential(&self) -> Option<TrustedCredentialPubkey> {
        Some(TrustedCredentialPubkey {
            pubkey: CredentialManager::decode_pubkey_b64(&self.pubkey)?,
            groups: self.grant.groups.clone(),
            allow_relay: self.grant.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.grant.allowed_proxy_cidrs.clone(),
            reusable: Some(self.grant.reusable),
        })
    }

    fn to_credential_info(&self, credential_id: &str) -> CredentialInfo {
        CredentialInfo {
            credential_id: credential_id.to_string(),
            groups: self.grant.groups.clone(),
            allow_relay: self.grant.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.grant.allowed_proxy_cidrs.clone(),
            reusable: Some(self.grant.reusable),
            public_key_fingerprint: CredentialManager::public_key_fingerprint(&self.pubkey)
                .unwrap_or_default(),
            source: self.effective_source(),
        }
    }

    fn from_managed(entry: &ManagedCredentialConfig) -> Result<Self, String> {
        let credential_id = entry.credential_id.trim();
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(entry.credential_secret.trim())
            .map_err(|_| format!("credential_secret for {credential_id} must be base64"))?
            .try_into()
            .map_err(|_| format!("credential_secret for {credential_id} must contain 32 bytes"))?;
        let private = StaticSecret::from(private_bytes);
        let grant = CredentialGrant::new(
            entry.groups.clone(),
            entry.allow_relay,
            entry.allowed_proxy_cidrs.clone(),
            entry.reusable,
        )
        .map_err(|error| {
            format!(
                "invalid allowed_proxy_cidr for {credential_id}: {}",
                error.0
            )
        })?;
        Ok(Self {
            pubkey: BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()),
            private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            grant,
            expiry_unix: entry.expiry_unix,
            created_at_unix: 0,
            source: Some(CredentialSource::ConfigManaged),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    pub credential_id: String,
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub expiry_unix: i64,
    pub allowed_proxy_cidrs: Vec<String>,
    pub reusable: Option<bool>,
    pub public_key_fingerprint: String,
    pub source: CredentialSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCredential {
    pub credential_id: String,
    pub secret: String,
    pub expiry_unix: i64,
    pub changed: bool,
}

pub trait CredentialStorage: Send + Sync + 'static {
    fn load(&self) -> anyhow::Result<Option<String>>;

    /// Atomically replaces the previously committed credential snapshot.
    /// Returning an error must leave that snapshot readable.
    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()>;
}

#[derive(Default)]
struct CredentialState {
    base: HashMap<String, CredentialEntry>,
    managed: HashMap<String, CredentialEntry>,
    pending_managed: Option<HashMap<String, CredentialEntry>>,
    ephemeral: HashMap<uuid::Uuid, CredentialEntry>,
}

pub(crate) struct CredentialManager {
    state: Mutex<CredentialState>,
    storage: Option<Arc<dyn CredentialStorage>>,
    storage_load_error: Option<String>,
}

/// A validated managed credential replacement awaiting installation.
#[cfg(feature = "web-client")]
pub(crate) struct ManagedCredentialReplacement<'a> {
    manager: &'a CredentialManager,
    changed: bool,
    installed: bool,
}

#[cfg(feature = "web-client")]
impl Drop for ManagedCredentialReplacement<'_> {
    fn drop(&mut self) {
        if self.changed && !self.installed {
            self.manager.state.lock().unwrap().pending_managed = None;
        }
    }
}

impl Default for CredentialManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate a complete managed credential replacement with the same
/// normalization and key-identity rules used when it is installed.
#[cfg(any(feature = "management-rpc", feature = "browser-config"))]
pub fn validate_managed_credential_set(
    credentials: &[crate::proto::api::manage::ManagedCredentialConfig],
) -> Result<(), String> {
    let credentials: Vec<_> = credentials
        .iter()
        .map(|credential| ManagedCredentialConfig {
            credential_id: credential.credential_id.clone(),
            credential_secret: credential.credential_secret.clone(),
            groups: credential.groups.clone(),
            allow_relay: credential.allow_relay,
            allowed_proxy_cidrs: credential.allowed_proxy_cidrs.clone(),
            expiry_unix: credential.expiry_unix,
            reusable: credential.reusable.unwrap_or(true),
        })
        .collect();
    CredentialManager::build_managed_entries(&credentials).map(|_| ())
}

impl CredentialManager {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CredentialState::default()),
            storage: None,
            storage_load_error: None,
        }
    }

    pub fn from_storage(storage: Arc<dyn CredentialStorage>) -> Self {
        let loaded = match storage.load() {
            Ok(Some(serialized)) => serde_json::from_str(&serialized)
                .map_err(anyhow::Error::from)
                .and_then(Self::normalize_loaded_entries),
            Ok(None) => Ok(HashMap::new()),
            Err(error) => Err(error),
        };
        let (base, storage_load_error) = match loaded {
            Ok(base) => (base, None),
            Err(error) => {
                tracing::error!(?error, "credential storage is unavailable");
                (HashMap::new(), Some(error.to_string()))
            }
        };
        Self {
            state: Mutex::new(CredentialState {
                base,
                ..Default::default()
            }),
            storage: Some(storage),
            storage_load_error,
        }
    }

    fn normalize_loaded_entries(
        mut entries: HashMap<String, CredentialEntry>,
    ) -> anyhow::Result<HashMap<String, CredentialEntry>> {
        for (credential_id, entry) in &mut entries {
            if credential_id.trim().is_empty() {
                anyhow::bail!("invalid stored credential: credential_id must not be empty");
            }
            let Some(decoded_pubkey) = Self::decode_pubkey_b64(&entry.pubkey) else {
                anyhow::bail!(
                    "invalid stored credential {credential_id}: pubkey must be base64-encoded 32 bytes"
                );
            };
            if decoded_pubkey.iter().all(|&byte| byte == 0) {
                anyhow::bail!(
                    "invalid stored credential {credential_id}: pubkey must not be all zeros"
                );
            }
            if entry.source == Some(CredentialSource::ConfigManaged) {
                anyhow::bail!(
                    "invalid stored credential {credential_id}: config_managed entries are not allowed in credential storage"
                );
            }
            if entry.source == Some(CredentialSource::DynamicPubkeyLease)
                && entry.private_key.is_some()
            {
                anyhow::bail!(
                    "invalid stored credential {credential_id}: dynamic_pubkey_lease must not store a private key"
                );
            }
            if entry.source == Some(CredentialSource::LocalGenerated) && entry.private_key.is_none()
            {
                anyhow::bail!(
                    "invalid stored credential {credential_id}: local_generated must store a private key"
                );
            }
            entry.grant.normalize().map_err(|error| {
                anyhow::anyhow!("invalid stored credential {credential_id}: {error}")
            })?;
            entry.source = Some(entry.effective_source());
        }
        Ok(entries)
    }

    pub fn generate_credential_with_options(
        &self,
        options: CredentialCreateOptions,
    ) -> Result<GeneratedCredential, String> {
        let CredentialCreateOptions {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            reusable,
        } = options;
        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let mut state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        let mut updated = state.base.clone();
        updated.retain(|_, entry| entry.is_active_at(now));
        let id = if let Some(id) = credential_id
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
        {
            if Self::managed_contains_id(&state, &id) {
                return Err(format!("credential_id {id} is managed by configuration"));
            }
            if Self::ephemeral_contains_id(&state, &id) {
                return Err(format!(
                    "credential_id {id} is already used by an ephemeral credential"
                ));
            }
            if let Some(existing) = updated.get(&id) {
                if existing.effective_source() == CredentialSource::DynamicPubkeyLease {
                    return Err(format!(
                        "credential_id {id} is a pubkey-only credential and has no stored secret"
                    ));
                }
                let Some(secret) = existing.private_key.as_ref().filter(|s| !s.is_empty()) else {
                    return Err(format!(
                        "credential_id {id} is a pubkey-only credential and has no stored secret"
                    ));
                };
                return Ok(GeneratedCredential {
                    credential_id: id,
                    secret: secret.clone(),
                    expiry_unix: existing.expiry_unix,
                    changed: false,
                });
            }
            id
        } else {
            loop {
                let id = uuid::Uuid::new_v4().to_string();
                if !updated.contains_key(&id)
                    && !Self::managed_contains_id(&state, &id)
                    && !Self::ephemeral_contains_id(&state, &id)
                {
                    break id;
                }
            }
        };
        let grant = CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
            .map_err(|error| error.to_string())?;

        let (entry, secret) = loop {
            let generated = Self::build_entry(grant.clone(), ttl);
            let public_key_in_use = updated
                .values()
                .chain(Self::managed_values(&state))
                .chain(state.ephemeral.values())
                .any(|existing| existing.pubkey == generated.0.pubkey);
            if !public_key_in_use {
                break generated;
            }
        };
        let expiry_unix = entry.expiry_unix;
        updated.insert(id.clone(), entry);
        self.store_base(&updated)
            .map_err(|error| format!("failed to store credentials: {error}"))?;
        state.base = updated;
        Ok(GeneratedCredential {
            credential_id: id,
            secret,
            expiry_unix,
            changed: true,
        })
    }

    fn build_entry(grant: CredentialGrant, ttl: Duration) -> (CredentialEntry, String) {
        let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&private);
        let pubkey = BASE64_STANDARD.encode(public.as_bytes());
        let secret = BASE64_STANDARD.encode(private.as_bytes());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let expiry_unix = now + ttl.as_secs() as i64;

        let entry = CredentialEntry {
            pubkey,
            private_key: Some(secret.clone()),
            grant,
            expiry_unix,
            created_at_unix: now,
            source: Some(CredentialSource::LocalGenerated),
        };
        (entry, secret)
    }

    pub fn revoke_credential(&self, credential_id: &str) -> Result<bool, String> {
        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let mut state = self.state.lock().unwrap();
        if !state.base.contains_key(credential_id) {
            return Ok(false);
        }
        let mut updated = state.base.clone();
        updated.remove(credential_id);
        self.store_base(&updated)
            .map_err(|error| format!("failed to store credentials: {error}"))?;
        state.base = updated;
        Ok(true)
    }

    pub fn register_ephemeral_credential(
        &self,
        public_key: [u8; 32],
        groups: Vec<String>,
    ) -> Result<uuid::Uuid, String> {
        let entry = CredentialEntry {
            pubkey: BASE64_STANDARD.encode(public_key),
            private_key: None,
            grant: CredentialGrant::for_attached_peer(groups),
            expiry_unix: i64::MAX,
            created_at_unix: current_unix_timestamp(),
            source: None,
        };

        let mut state = self.state.lock().unwrap();
        if state
            .base
            .values()
            .chain(Self::managed_values(&state))
            .any(|existing| existing.pubkey == entry.pubkey)
            || state
                .ephemeral
                .values()
                .any(|existing| existing.pubkey == entry.pubkey)
        {
            return Err("credential public key is already registered".to_owned());
        }

        let credential_id = uuid::Uuid::new_v4();
        state.ephemeral.insert(credential_id, entry);
        Ok(credential_id)
    }

    pub fn update_ephemeral_credential_groups(
        &self,
        credential_id: uuid::Uuid,
        groups: Vec<String>,
    ) -> Option<bool> {
        let mut state = self.state.lock().unwrap();
        let credential = state.ephemeral.get_mut(&credential_id)?;
        if credential.grant.groups == groups {
            return Some(false);
        }
        credential.grant.groups = groups;
        Some(true)
    }

    pub fn revoke_ephemeral_credential(&self, credential_id: uuid::Uuid) -> bool {
        self.state
            .lock()
            .unwrap()
            .ephemeral
            .remove(&credential_id)
            .is_some()
    }

    pub fn upsert_credential(&self, options: CredentialUpsertOptions) -> Result<bool, String> {
        let CredentialUpsertOptions {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = options;
        let credential_id = credential_id.trim().to_string();
        if credential_id.is_empty() {
            return Err("credential_id must not be empty".to_string());
        }
        if expiry_unix <= current_unix_timestamp() {
            return Err("expiry_unix must be in the future".to_string());
        }

        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(credential_secret.trim())
            .map_err(|_| "credential_secret must be base64".to_string())?
            .try_into()
            .map_err(|_| "credential_secret must contain 32 bytes".to_string())?;
        let private = StaticSecret::from(private_bytes);
        let grant = CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
            .map_err(|error| error.to_string())?;
        let entry = CredentialEntry {
            pubkey: BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()),
            private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            grant,
            expiry_unix,
            created_at_unix: current_unix_timestamp(),
            source: Some(CredentialSource::LocalGenerated),
        };

        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let mut state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        let mut updated = state.base.clone();
        updated.retain(|_, existing| existing.is_active_at(now));
        if Self::managed_contains_id(&state, &credential_id) {
            return Err(format!(
                "credential_id {credential_id} is managed by configuration"
            ));
        }
        if updated.get(&credential_id).is_some_and(|existing| {
            existing.effective_source() == CredentialSource::DynamicPubkeyLease
        }) {
            return Err(format!(
                "credential_id {credential_id} is owned by a dynamic pubkey lease"
            ));
        }
        if updated
            .iter()
            .chain(Self::managed_entries(&state))
            .any(|(existing_id, existing)| {
                existing_id != &credential_id && existing.pubkey == entry.pubkey
            })
        {
            return Err("credential_secret is already used by another credential_id".to_string());
        }
        if state
            .ephemeral
            .values()
            .any(|existing| existing.pubkey == entry.pubkey)
        {
            return Err("credential public key is already registered".to_owned());
        }
        let changed = updated.get(&credential_id).is_none_or(|existing| {
            existing.private_key != entry.private_key
                || existing.pubkey != entry.pubkey
                || existing.grant != entry.grant
                || existing.expiry_unix != entry.expiry_unix
        });
        if !changed {
            return Ok(false);
        }

        updated.insert(credential_id, entry);
        self.store_base(&updated)
            .map_err(|error| format!("failed to store credentials: {error}"))?;
        state.base = updated;
        Ok(true)
    }

    /// Register a public-key-only dynamic credential lease in `state.base`.
    ///
    /// Rejects cross-domain ID/public-key conflicts across `base`, `managed`,
    /// `pending_managed`, and `ephemeral`, as well as active lease IDs bound to
    /// a different public key. Re-registering the same active
    /// `(credential_id, public_key)` updates its grant/expiry in place (preserving
    /// `created_at_unix`) or returns `Ok(false)` when unchanged.
    pub fn register_pubkey_credential(
        &self,
        options: CredentialPubkeyRegisterOptions,
    ) -> Result<bool, String> {
        let CredentialPubkeyRegisterOptions {
            credential_id,
            public_key,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = options;
        let credential_id = credential_id.trim().to_string();
        if credential_id.is_empty() {
            return Err("credential_id must not be empty".to_string());
        }
        if public_key == [0u8; 32] {
            return Err("public_key must not be all zeros".to_string());
        }
        validate_pubkey_lease_expiry(expiry_unix, current_unix_timestamp())?;
        let grant = CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
            .map_err(|error| error.to_string())?;
        let encoded_pubkey = BASE64_STANDARD.encode(public_key);

        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let mut state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        validate_pubkey_lease_expiry(expiry_unix, now)?;

        let mut updated = state.base.clone();
        updated.retain(|_, existing| existing.is_active_at(now));

        if Self::managed_contains_id(&state, &credential_id) {
            return Err(format!(
                "credential_id {credential_id} is managed by configuration"
            ));
        }
        if Self::ephemeral_contains_id(&state, &credential_id) {
            return Err(format!(
                "credential_id {credential_id} is already used by an ephemeral credential"
            ));
        }
        if let Some(existing) = updated.get(&credential_id) {
            match existing.effective_source() {
                CredentialSource::DynamicPubkeyLease => {
                    if existing.pubkey != encoded_pubkey {
                        return Err(format!(
                            "credential_id {credential_id} is already registered to a different public key"
                        ));
                    }
                }
                CredentialSource::ConfigManaged => {
                    return Err(format!(
                        "credential_id {credential_id} is managed by configuration"
                    ));
                }
                CredentialSource::LocalGenerated => {
                    return Err(format!(
                        "credential_id {credential_id} is owned by a secret-backed credential"
                    ));
                }
            }
        }

        let pubkey_bound_elsewhere =
            updated
                .iter()
                .chain(Self::managed_entries(&state))
                .any(|(existing_id, existing)| {
                    existing_id != &credential_id && existing.pubkey == encoded_pubkey
                })
                || state
                    .ephemeral
                    .values()
                    .any(|existing| existing.pubkey == encoded_pubkey);
        if pubkey_bound_elsewhere {
            return Err(
                "credential public key is already bound to another active credential_id".to_owned(),
            );
        }

        let unchanged = updated.get(&credential_id).is_some_and(|existing| {
            existing.pubkey == encoded_pubkey
                && existing.private_key.is_none()
                && existing.grant == grant
                && existing.expiry_unix == expiry_unix
                && existing.effective_source() == CredentialSource::DynamicPubkeyLease
        });
        if unchanged {
            return Ok(false);
        }

        let created_at_unix = updated
            .get(&credential_id)
            .map(|existing| existing.created_at_unix)
            .unwrap_or(now);

        let entry = CredentialEntry {
            pubkey: encoded_pubkey,
            private_key: None,
            grant,
            expiry_unix,
            created_at_unix,
            source: Some(CredentialSource::DynamicPubkeyLease),
        };
        updated.insert(credential_id, entry);
        self.store_base(&updated)
            .map_err(|error| format!("failed to store credentials: {error}"))?;
        state.base = updated;
        Ok(true)
    }

    /// Strictly renew an existing, active `DynamicPubkeyLease` in `state.base`.
    ///
    /// Fails without mutating state if the lease does not exist, was revoked,
    /// has already expired, has a mismatched `public_key`, or belongs to another
    /// credential source. Never implicitly re-registers a missing/revoked/expired
    /// credential.
    pub fn renew_pubkey_credential(
        &self,
        options: CredentialPubkeyRenewOptions,
    ) -> Result<bool, String> {
        let CredentialPubkeyRenewOptions {
            credential_id,
            public_key,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = options;
        let credential_id = credential_id.trim().to_string();
        if credential_id.is_empty() {
            return Err("credential_id must not be empty".to_string());
        }
        if public_key == [0u8; 32] {
            return Err("public_key must not be all zeros".to_string());
        }
        validate_pubkey_lease_expiry(expiry_unix, current_unix_timestamp())?;
        let normalized_cidrs = if let Some(cidrs) = allowed_proxy_cidrs {
            let mut grant = CredentialGrant::new(Vec::new(), false, cidrs, false)
                .map_err(|error| error.to_string())?;
            grant.normalize().map_err(|error| error.to_string())?;
            Some(grant.allowed_proxy_cidrs)
        } else {
            None
        };
        let encoded_pubkey = BASE64_STANDARD.encode(public_key);

        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let mut state = self.state.lock().unwrap();
        let now = current_unix_timestamp();
        validate_pubkey_lease_expiry(expiry_unix, now)?;

        if Self::managed_contains_id(&state, &credential_id) {
            return Err(format!(
                "credential_id {credential_id} is managed by configuration and cannot be renewed"
            ));
        }
        if Self::ephemeral_contains_id(&state, &credential_id) {
            return Err(format!(
                "credential_id {credential_id} is an ephemeral credential and cannot be renewed"
            ));
        }

        let Some(existing) = state.base.get(&credential_id) else {
            return Err(format!(
                "credential_id {credential_id} does not exist or has been revoked and cannot be renewed"
            ));
        };
        match existing.effective_source() {
            CredentialSource::DynamicPubkeyLease => {}
            CredentialSource::ConfigManaged => {
                return Err(format!(
                    "credential_id {credential_id} is managed by configuration and cannot be renewed"
                ));
            }
            CredentialSource::LocalGenerated => {
                return Err(format!(
                    "credential_id {credential_id} is owned by a secret-backed credential and cannot be renewed"
                ));
            }
        }
        if !existing.is_active_at(now) {
            return Err(format!(
                "credential_id {credential_id} has expired and cannot be renewed"
            ));
        }
        if existing.pubkey != encoded_pubkey {
            return Err(format!(
                "credential_id {credential_id} public_key does not match the active lease"
            ));
        }

        let pubkey_bound_elsewhere = Self::managed_entries(&state).any(|(existing_id, entry)| {
            existing_id != &credential_id && entry.pubkey == encoded_pubkey
        }) || state
            .ephemeral
            .values()
            .any(|entry| entry.pubkey == encoded_pubkey);
        if pubkey_bound_elsewhere {
            return Err(
                "credential public key is already bound to another active credential_id".to_owned(),
            );
        }

        let next_grant = CredentialGrant::new(
            groups,
            allow_relay.unwrap_or(existing.grant.allow_relay),
            normalized_cidrs.unwrap_or_else(|| existing.grant.allowed_proxy_cidrs.clone()),
            reusable.unwrap_or(existing.grant.reusable),
        )
        .map_err(|error| error.to_string())?;

        let unchanged = existing.pubkey == encoded_pubkey
            && existing.private_key.is_none()
            && existing.grant == next_grant
            && existing.expiry_unix == expiry_unix
            && existing.effective_source() == CredentialSource::DynamicPubkeyLease;
        if unchanged {
            return Ok(false);
        }

        let created_at_unix = existing.created_at_unix;
        let mut updated = state.base.clone();
        updated.retain(|_, entry| entry.is_active_at(now));
        updated.insert(
            credential_id,
            CredentialEntry {
                pubkey: encoded_pubkey,
                private_key: None,
                grant: next_grant,
                expiry_unix,
                created_at_unix,
                source: Some(CredentialSource::DynamicPubkeyLease),
            },
        );
        self.store_base(&updated)
            .map_err(|error| format!("failed to store credentials: {error}"))?;
        state.base = updated;
        Ok(true)
    }

    pub fn remove_expired_credentials(&self) -> bool {
        self.remove_expired_credentials_at(current_unix_timestamp())
    }

    fn remove_expired_credentials_at(&self, now: i64) -> bool {
        let mut state = self.state.lock().unwrap();
        let mut updated = state.base.clone();
        updated.retain(|_, entry| entry.is_active_at(now));
        if updated == state.base {
            return false;
        }
        if let Err(error) = self.store_base(&updated) {
            tracing::warn!(?error, "failed to remove expired credentials");
            return false;
        }
        state.base = updated;
        true
    }

    pub fn get_trusted_pubkeys(&self, network_secret: &str) -> Vec<TrustedCredentialPubkeyProof> {
        let now = current_unix_timestamp();
        let to_proof = |entry: &CredentialEntry| {
            entry.to_trusted_credential().map(|credential| {
                TrustedCredentialPubkeyProof::new_signed(credential, network_secret)
            })
        };
        let state = self.state.lock().unwrap();
        let mut trusted = state
            .base
            .values()
            .chain(state.managed.values())
            .filter(|entry| entry.is_active_at(now))
            .filter_map(to_proof)
            .collect::<Vec<_>>();
        trusted.extend(state.ephemeral.values().filter_map(to_proof));
        trusted.sort_unstable_by(|left, right| {
            let left_pubkey = left
                .credential
                .as_ref()
                .map(|credential| credential.pubkey.as_slice())
                .unwrap_or_default();
            let right_pubkey = right
                .credential
                .as_ref()
                .map(|credential| credential.pubkey.as_slice())
                .unwrap_or_default();
            left_pubkey.cmp(right_pubkey)
        });
        trusted
    }

    pub fn is_pubkey_trusted(&self, pubkey: &[u8]) -> bool {
        let now = current_unix_timestamp();
        let encoded = BASE64_STANDARD.encode(pubkey);
        let state = self.state.lock().unwrap();
        state
            .base
            .values()
            .chain(state.managed.values())
            .any(|entry| entry.pubkey == encoded && entry.is_active_at(now))
            || state
                .ephemeral
                .values()
                .any(|entry| entry.pubkey == encoded)
    }

    pub fn list_credentials(&self) -> Vec<CredentialInfo> {
        let now = current_unix_timestamp();

        let state = self.state.lock().unwrap();
        let mut credentials = state
            .base
            .iter()
            .chain(state.managed.iter())
            .filter(|(_, entry)| entry.is_active_at(now))
            .map(|(id, entry)| entry.to_credential_info(id))
            .collect::<Vec<_>>();
        credentials.sort_unstable_by(|left, right| left.credential_id.cmp(&right.credential_id));
        credentials
    }

    pub fn install_initial_managed_credentials(
        &self,
        credentials: &[ManagedCredentialConfig],
    ) -> Result<(), String> {
        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let replacement = Self::build_managed_entries(credentials)?;
        let mut state = self.state.lock().unwrap();
        Self::validate_managed_conflicts(&state, &replacement)?;
        state.managed = replacement;
        Ok(())
    }

    /// Fallible checks for a managed credential replacement (secret parsing,
    /// duplicate IDs/keys, conflicts with base/ephemeral credentials). Must
    /// run before the candidate is persisted so a rejected patch never
    /// reaches disk.
    #[cfg(feature = "web-client")]
    pub fn validate_managed_credentials(
        &self,
        credentials: &[ManagedCredentialConfig],
    ) -> Result<ManagedCredentialReplacement<'_>, String> {
        let replacement = Self::build_managed_entries(credentials)?;
        let mut state = self.state.lock().unwrap();
        if state.pending_managed.is_some() {
            return Err("managed credential replacement is already pending".to_owned());
        }
        Self::validate_managed_conflicts(&state, &replacement)?;
        let changed = state.managed != replacement;
        if changed {
            state.pending_managed = Some(replacement);
        }
        Ok(ManagedCredentialReplacement {
            manager: self,
            changed,
            installed: false,
        })
    }

    /// Installs a replacement whose IDs and public keys were reserved by
    /// [`Self::validate_managed_credentials`].
    #[cfg(feature = "web-client")]
    pub fn install_managed_credentials(mut replacement: ManagedCredentialReplacement<'_>) -> bool {
        if !replacement.changed {
            return false;
        }
        let mut state = replacement.manager.state.lock().unwrap();
        state.managed = state
            .pending_managed
            .take()
            .expect("validated managed credential replacement must remain reserved");
        replacement.installed = true;
        true
    }

    fn ephemeral_contains_id(state: &CredentialState, credential_id: &str) -> bool {
        uuid::Uuid::parse_str(credential_id).is_ok_and(|uuid| state.ephemeral.contains_key(&uuid))
    }

    fn managed_contains_id(state: &CredentialState, credential_id: &str) -> bool {
        state.managed.contains_key(credential_id)
            || state
                .pending_managed
                .as_ref()
                .is_some_and(|pending| pending.contains_key(credential_id))
    }

    fn managed_entries(
        state: &CredentialState,
    ) -> impl Iterator<Item = (&String, &CredentialEntry)> {
        state.managed.iter().chain(
            state
                .pending_managed
                .iter()
                .flat_map(|pending| pending.iter()),
        )
    }

    fn managed_values(state: &CredentialState) -> impl Iterator<Item = &CredentialEntry> {
        Self::managed_entries(state).map(|(_, entry)| entry)
    }

    fn build_managed_entries(
        credentials: &[ManagedCredentialConfig],
    ) -> Result<HashMap<String, CredentialEntry>, String> {
        let mut entries = HashMap::with_capacity(credentials.len());
        let mut public_keys = HashSet::with_capacity(credentials.len());
        for credential in credentials {
            let credential_id = credential.credential_id.trim().to_owned();
            if credential_id.is_empty() {
                return Err("credential_id must not be empty".to_owned());
            }
            let entry = CredentialEntry::from_managed(credential)?;
            if !public_keys.insert(entry.pubkey.clone()) {
                return Err("credential_secret is assigned to multiple credential IDs".to_owned());
            }
            if entries.insert(credential_id.clone(), entry).is_some() {
                return Err(format!("duplicate managed credential_id: {credential_id}"));
            }
        }
        Ok(entries)
    }

    fn validate_managed_conflicts(
        state: &CredentialState,
        replacement: &HashMap<String, CredentialEntry>,
    ) -> Result<(), String> {
        if let Some(credential_id) = replacement.keys().find(|id| state.base.contains_key(*id)) {
            return Err(format!(
                "credential_id {credential_id} is already owned by the credential file"
            ));
        }
        if replacement.values().any(|entry| {
            state
                .base
                .values()
                .chain(state.ephemeral.values())
                .any(|existing| existing.pubkey == entry.pubkey)
        }) {
            return Err("credential public key is already registered".to_owned());
        }
        Ok(())
    }

    fn decode_pubkey_b64(s: &str) -> Option<Vec<u8>> {
        let decoded = BASE64_STANDARD.decode(s).ok()?;
        if decoded.len() != 32 {
            return None;
        }
        Some(decoded)
    }

    fn public_key_fingerprint(pubkey: &str) -> Option<String> {
        let decoded = Self::decode_pubkey_b64(pubkey)?;
        Some(
            Sha256::digest(decoded)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        )
    }

    fn ensure_storage_available(&self) -> anyhow::Result<()> {
        if let Some(error) = &self.storage_load_error {
            anyhow::bail!("credential storage is unavailable: {error}");
        }
        Ok(())
    }

    fn store_base(&self, base: &HashMap<String, CredentialEntry>) -> anyhow::Result<()> {
        self.ensure_storage_available()?;
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        storage.store(&serde_json::to_string_pretty(base)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed_credential(
        credential_id: &str,
        secret_byte: u8,
        expiry_unix: i64,
    ) -> ManagedCredentialConfig {
        ManagedCredentialConfig {
            credential_id: credential_id.to_owned(),
            credential_secret: BASE64_STANDARD.encode([secret_byte; 32]),
            groups: vec!["ops".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
            expiry_unix,
            reusable: true,
        }
    }

    #[test]
    fn managed_credential_trims_allowed_proxy_cidrs() {
        let mut credential = managed_credential("managed", 1, i64::MAX);
        credential.allowed_proxy_cidrs = vec![" 10.0.0.0/24 ".to_owned()];

        let entry = CredentialEntry::from_managed(&credential).unwrap();

        assert_eq!(entry.grant.allowed_proxy_cidrs, ["10.0.0.0/24"]);
    }

    #[test]
    fn generated_and_imported_credentials_normalize_allowed_proxy_cidrs() {
        let source = CredentialManager::new();
        let generated = source
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: vec![" 10.0.0.0/24 ".to_owned()],
                ttl: Duration::from_secs(3600),
                credential_id: None,
                reusable: true,
            })
            .unwrap();
        assert_eq!(
            source.list_credentials()[0].allowed_proxy_cidrs,
            ["10.0.0.0/24"]
        );

        let target = CredentialManager::new();
        target
            .upsert_credential(CredentialUpsertOptions {
                credential_id: "imported".to_owned(),
                credential_secret: generated.secret,
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: vec![" 192.168.0.0/16 ".to_owned()],
                expiry_unix: generated.expiry_unix,
                reusable: true,
            })
            .unwrap();
        assert_eq!(
            target.list_credentials()[0].allowed_proxy_cidrs,
            ["192.168.0.0/16"]
        );
    }

    impl CredentialManager {
        pub(crate) fn generate_credential(
            &self,
            groups: Vec<String>,
            allow_relay: bool,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
        ) -> GeneratedCredential {
            self.generate_credential_with_options(CredentialCreateOptions {
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                ttl,
                credential_id: None,
                reusable: true,
            })
            .unwrap()
        }

        fn generate_credential_with_id(
            &self,
            groups: Vec<String>,
            allow_relay: bool,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
            credential_id: Option<String>,
        ) -> GeneratedCredential {
            self.generate_credential_with_options(CredentialCreateOptions {
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                ttl,
                credential_id,
                reusable: true,
            })
            .unwrap()
        }
    }

    #[derive(Default)]
    struct MemoryCredentialStorage {
        serialized: Mutex<Option<String>>,
    }

    impl CredentialStorage for MemoryCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }
    }

    fn credential_storage_with_proxy_cidr(
        allowed_proxy_cidr: &str,
    ) -> (Arc<MemoryCredentialStorage>, String) {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let generated = manager.generate_credential(
            Vec::new(),
            false,
            vec!["10.0.0.0/24".to_owned()],
            Duration::from_secs(3600),
        );
        let serialized = storage.serialized.lock().unwrap().clone().unwrap();
        let mut snapshot: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        snapshot[&generated.credential_id]["allowed_proxy_cidrs"][0] = allowed_proxy_cidr.into();
        *storage.serialized.lock().unwrap() = Some(serde_json::to_string(&snapshot).unwrap());
        (storage, generated.credential_id)
    }

    struct FailOnceCredentialStorage {
        serialized: Mutex<Option<String>>,
        fail_next_store: Mutex<bool>,
    }

    impl Default for FailOnceCredentialStorage {
        fn default() -> Self {
            Self {
                serialized: Mutex::new(None),
                fail_next_store: Mutex::new(true),
            }
        }
    }

    impl CredentialStorage for FailOnceCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            let mut fail_next_store = self.fail_next_store.lock().unwrap();
            if *fail_next_store {
                *fail_next_store = false;
                anyhow::bail!("injected credential storage failure");
            }
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }
    }

    #[test]
    fn generate_and_revoke_credential() {
        let mgr = CredentialManager::new();
        let generated = mgr.generate_credential(
            vec!["guest".to_string()],
            false,
            vec![],
            Duration::from_secs(3600),
        );

        assert!(!generated.credential_id.is_empty());
        assert!(!generated.secret.is_empty());
        assert!(generated.expiry_unix > current_unix_timestamp());
        assert!(generated.changed);
        assert!(uuid::Uuid::parse_str(&generated.credential_id).is_ok());

        let privkey_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let private = StaticSecret::from(privkey_bytes);
        let pubkey_bytes = PublicKey::from(&private).as_bytes().to_vec();
        assert!(mgr.is_pubkey_trusted(&pubkey_bytes));

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().groups,
            vec!["guest".to_string()]
        );
        assert_eq!(trusted[0].credential.as_ref().unwrap().reusable, Some(true));

        assert!(mgr.revoke_credential(&generated.credential_id).unwrap());
        assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
    }

    #[test]
    fn fixed_id_reuses_existing_secret() {
        let mgr = CredentialManager::new();
        let fixed_id = "fixed-credential-id".to_string();
        let first = mgr.generate_credential_with_id(
            vec!["group-a".to_string()],
            false,
            vec!["10.0.0.0/24".to_string()],
            Duration::from_secs(3600),
            Some(fixed_id.clone()),
        );
        let second = mgr.generate_credential_with_id(
            vec!["group-b".to_string()],
            true,
            vec!["192.168.0.0/16".to_string()],
            Duration::from_secs(7200),
            Some(fixed_id.clone()),
        );

        assert_eq!(first.credential_id, fixed_id);
        assert_eq!(second.credential_id, fixed_id);
        assert_eq!(first.secret, second.secret);
        assert!(first.changed);
        assert!(!second.changed);

        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, fixed_id);
        assert_eq!(list[0].groups, vec!["group-a".to_string()]);
        assert!(!list[0].allow_relay);
        assert_eq!(list[0].allowed_proxy_cidrs, vec!["10.0.0.0/24".to_string()]);
        assert_eq!(list[0].reusable, Some(true));
        assert_eq!(list[0].public_key_fingerprint.len(), 64);
    }

    #[test]
    fn upsert_credential_preserves_key_attributes_and_storage() {
        let source = CredentialManager::new();
        let generated = source
            .generate_credential_with_options(CredentialCreateOptions {
                groups: vec!["users".to_string()],
                allow_relay: false,
                allowed_proxy_cidrs: vec!["10.0.0.0/8".to_string()],
                ttl: Duration::from_secs(3600),
                credential_id: Some("shared-id".to_string()),
                reusable: false,
            })
            .unwrap();
        let source_info = source.list_credentials().remove(0);
        let options = CredentialUpsertOptions {
            credential_id: generated.credential_id,
            credential_secret: generated.secret,
            groups: source_info.groups.clone(),
            allow_relay: source_info.allow_relay,
            allowed_proxy_cidrs: source_info.allowed_proxy_cidrs.clone(),
            expiry_unix: source_info.expiry_unix,
            reusable: source_info.reusable.unwrap(),
        };

        let storage = Arc::new(MemoryCredentialStorage::default());
        let target = CredentialManager::from_storage(storage.clone());
        assert!(target.upsert_credential(options.clone()).unwrap());
        assert!(!target.upsert_credential(options).unwrap());
        assert_eq!(target.list_credentials(), vec![source_info.clone()]);
        assert_eq!(
            CredentialManager::from_storage(storage).list_credentials(),
            vec![source_info]
        );
    }

    #[test]
    fn upsert_credential_can_retry_after_storage_failure() {
        let source = CredentialManager::new();
        let generated =
            source.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        let options = CredentialUpsertOptions {
            credential_id: generated.credential_id,
            credential_secret: generated.secret,
            groups: vec!["users".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: vec![],
            expiry_unix: generated.expiry_unix,
            reusable: true,
        };

        let storage = Arc::new(FailOnceCredentialStorage::default());
        let target = CredentialManager::from_storage(storage.clone());
        assert!(target.upsert_credential(options.clone()).is_err());
        assert!(target.list_credentials().is_empty());

        assert!(target.upsert_credential(options).unwrap());
        assert_eq!(target.list_credentials().len(), 1);
        assert_eq!(
            CredentialManager::from_storage(storage)
                .list_credentials()
                .len(),
            1
        );
    }

    #[test]
    fn upsert_credential_rejects_public_key_assigned_to_another_id() {
        let source = CredentialManager::new();
        let generated =
            source.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        let options = CredentialUpsertOptions {
            credential_id: "original-id".to_string(),
            credential_secret: generated.secret,
            groups: vec!["users".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: vec![],
            expiry_unix: generated.expiry_unix,
            reusable: true,
        };

        let target = CredentialManager::new();
        assert!(target.upsert_credential(options.clone()).unwrap());

        let duplicate = CredentialUpsertOptions {
            credential_id: "duplicate-id".to_string(),
            groups: vec!["admins".to_string()],
            ..options
        };
        assert_eq!(
            target.upsert_credential(duplicate).unwrap_err(),
            "credential_secret is already used by another credential_id"
        );

        let credentials = target.list_credentials();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].credential_id, "original-id");
        assert_eq!(credentials[0].groups, vec!["users".to_string()]);
    }

    #[test]
    fn expired_credentials_are_filtered() {
        let mgr = CredentialManager::new();
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(0));

        assert_eq!(mgr.list_credentials().len(), 1);
        assert!(mgr.remove_expired_credentials());
        assert_eq!(mgr.list_credentials().len(), 1);
    }

    #[test]
    fn injected_storage_loads_and_persists_mutations() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let generated =
            manager.generate_credential(vec![], false, vec![], Duration::from_secs(3600));

        let reloaded = CredentialManager::from_storage(storage.clone());
        assert_eq!(
            reloaded.list_credentials()[0].credential_id,
            generated.credential_id
        );

        assert!(manager.revoke_credential(&generated.credential_id).unwrap());
        let reloaded = CredentialManager::from_storage(storage);
        assert!(reloaded.list_credentials().is_empty());
    }

    #[test]
    fn stored_credentials_normalize_allowed_proxy_cidrs_on_load() {
        let (storage, credential_id) = credential_storage_with_proxy_cidr(" 10.0.0.0/24 ");

        let manager = CredentialManager::from_storage(storage);

        assert_eq!(manager.list_credentials()[0].credential_id, credential_id);
        assert_eq!(
            manager.list_credentials()[0].allowed_proxy_cidrs,
            ["10.0.0.0/24"]
        );
    }

    #[test]
    fn stored_credentials_with_invalid_proxy_cidr_fail_closed() {
        let (storage, credential_id) = credential_storage_with_proxy_cidr("not-a-cidr");

        let manager = CredentialManager::from_storage(storage);

        assert!(manager.list_credentials().is_empty());
        let error = manager
            .install_initial_managed_credentials(&[])
            .unwrap_err();
        assert!(error.contains(&credential_id), "{error}");
        assert!(error.contains("invalid allowed_proxy_cidr"), "{error}");
    }

    #[test]
    fn credential_storage_schema_remains_flat() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        manager.generate_credential(
            vec!["ops".to_owned()],
            true,
            vec!["10.0.0.0/24".to_owned()],
            Duration::from_secs(3600),
        );

        let serialized = storage.serialized.lock().unwrap().clone().unwrap();
        let mut snapshot: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        let entry = snapshot.as_object().unwrap().values().next().unwrap();

        assert!(entry.get("grant").is_none());
        assert_eq!(entry["groups"][0], "ops");
        assert_eq!(entry["allowed_proxy_cidrs"][0], "10.0.0.0/24");
        assert_eq!(entry["allow_relay"], true);
        assert_eq!(entry["reusable"], true);

        snapshot
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("reusable");
        let legacy: HashMap<String, CredentialEntry> = serde_json::from_value(snapshot).unwrap();
        assert!(legacy.values().next().unwrap().grant.reusable);
    }

    #[test]
    fn malformed_storage_is_fail_closed() {
        let storage = Arc::new(MemoryCredentialStorage {
            serialized: Mutex::new(Some("not json".to_owned())),
        });

        let manager = CredentialManager::from_storage(storage);

        assert!(manager.list_credentials().is_empty());
        assert!(manager.install_initial_managed_credentials(&[]).is_err());
    }

    #[test]
    fn ephemeral_credentials_are_trusted_but_not_persisted_or_listed() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let private = StaticSecret::from([7u8; 32]);
        let public = *PublicKey::from(&private).as_bytes();

        let credential_id = manager
            .register_ephemeral_credential(public, vec!["ops".to_owned()])
            .unwrap();

        assert!(manager.is_pubkey_trusted(&public));
        let trusted = manager.get_trusted_pubkeys("network-secret");
        assert_eq!(trusted.len(), 1);
        let credential = trusted[0].credential.as_ref().unwrap();
        assert_eq!(credential.pubkey, public);
        assert_eq!(credential.groups, ["ops"]);
        assert!(!credential.allow_relay);
        assert!(credential.allowed_proxy_cidrs.is_empty());
        assert_eq!(credential.reusable, Some(false));
        assert!(manager.list_credentials().is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());

        assert!(manager.revoke_ephemeral_credential(credential_id));
        assert!(!manager.is_pubkey_trusted(&public));
        assert!(manager.get_trusted_pubkeys("network-secret").is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn managed_credentials_work_without_base_storage_and_expire_in_place() {
        let manager = CredentialManager::new();
        let active = managed_credential("active", 1, current_unix_timestamp() + 60);
        let expired = managed_credential("expired", 2, current_unix_timestamp() - 1);

        manager
            .install_initial_managed_credentials(&[active.clone(), expired])
            .unwrap();

        assert_eq!(manager.list_credentials().len(), 1);
        assert_eq!(manager.list_credentials()[0].credential_id, "active");
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(active.credential_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public = PublicKey::from(&StaticSecret::from(private_bytes));
        assert!(manager.is_pubkey_trusted(public.as_bytes()));

        let replacement = manager.validate_managed_credentials(&[]).unwrap();
        assert!(replacement.changed);
        assert!(CredentialManager::install_managed_credentials(replacement));
        assert!(manager.list_credentials().is_empty());
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn pending_managed_replacement_reserves_ids_and_public_keys() {
        let manager = CredentialManager::new();
        let pending = managed_credential("pending", 5, current_unix_timestamp() + 60);
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&pending.credential_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public = PublicKey::from(&StaticSecret::from(private_bytes));

        let replacement = manager
            .validate_managed_credentials(std::slice::from_ref(&pending))
            .unwrap();

        let error = manager
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(60),
                credential_id: Some("pending".to_owned()),
                reusable: true,
            })
            .unwrap_err();
        assert!(error.contains("managed by configuration"));
        assert!(
            manager
                .register_ephemeral_credential(*public.as_bytes(), Vec::new())
                .is_err()
        );
        assert!(!manager.is_pubkey_trusted(public.as_bytes()));

        drop(replacement);
        assert!(
            manager
                .register_ephemeral_credential(*public.as_bytes(), Vec::new())
                .is_ok()
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn managed_and_base_credentials_must_be_disjoint() {
        let manager = CredentialManager::new();
        manager
            .install_initial_managed_credentials(&[managed_credential(
                "managed",
                3,
                current_unix_timestamp() + 60,
            )])
            .unwrap();

        let error = manager
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(60),
                credential_id: Some("managed".to_owned()),
                reusable: true,
            })
            .unwrap_err();
        assert!(error.contains("managed by configuration"));

        let generated =
            manager.generate_credential(Vec::new(), false, Vec::new(), Duration::from_secs(60));
        let conflicting = ManagedCredentialConfig {
            credential_id: "other".to_owned(),
            credential_secret: generated.secret,
            ..managed_credential("other", 4, current_unix_timestamp() + 60)
        };
        let error = manager
            .validate_managed_credentials(&[conflicting])
            .err()
            .unwrap();
        assert_eq!(error, "credential public key is already registered");
        // The rejected replacement must not have touched existing state.
        assert!(
            manager
                .list_credentials()
                .iter()
                .any(|info| info.credential_id == "managed")
        );
    }

    fn storage_with_pubkey_only_lease(
        credential_id: &str,
        secret_byte: u8,
        source: Option<&str>,
        secret_field: Option<&str>,
        expiry_unix: i64,
    ) -> (Arc<MemoryCredentialStorage>, [u8; 32]) {
        let public = *PublicKey::from(&StaticSecret::from([secret_byte; 32])).as_bytes();
        let mut entry = serde_json::json!({
            "pubkey": BASE64_STANDARD.encode(public),
            "groups": ["lease-group"],
            "allow_relay": false,
            "allowed_proxy_cidrs": ["10.20.0.0/24"],
            "reusable": false,
            "expiry_unix": expiry_unix,
            "created_at_unix": expiry_unix.saturating_sub(60),
        });
        if let Some(source) = source {
            entry["source"] = serde_json::json!(source);
        }
        if let Some(secret) = secret_field {
            entry["secret"] = serde_json::json!(secret);
        }
        let snapshot = serde_json::json!({ credential_id: entry });
        let storage = Arc::new(MemoryCredentialStorage {
            serialized: Mutex::new(Some(serde_json::to_string(&snapshot).unwrap())),
        });
        (storage, public)
    }

    #[test]
    fn generate_credential_rejects_pubkey_only_dynamic_lease() {
        let expiry_unix = current_unix_timestamp() + 3600;
        for (id, source, secret_field) in [
            ("dynamic-lease", Some("dynamic_pubkey_lease"), None),
            ("legacy-empty-secret", None, Some("")),
        ] {
            let (storage, public) =
                storage_with_pubkey_only_lease(id, 42, source, secret_field, expiry_unix);
            let before = storage.serialized.lock().unwrap().clone().unwrap();
            let manager = CredentialManager::from_storage(storage.clone());

            let error = manager
                .generate_credential_with_options(CredentialCreateOptions {
                    groups: vec!["admins".to_owned()],
                    allow_relay: true,
                    allowed_proxy_cidrs: Vec::new(),
                    ttl: Duration::from_secs(7200),
                    credential_id: Some(id.to_owned()),
                    reusable: true,
                })
                .unwrap_err();

            assert_eq!(
                error,
                format!("credential_id {id} is a pubkey-only credential and has no stored secret")
            );
            assert!(manager.is_pubkey_trusted(&public));
            let list = manager.list_credentials();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].credential_id, id);
            assert_eq!(list[0].groups, vec!["lease-group".to_owned()]);
            assert_eq!(list[0].source, CredentialSource::DynamicPubkeyLease);
            assert_eq!(
                storage.serialized.lock().unwrap().as_deref(),
                Some(before.as_str())
            );
        }
    }

    #[test]
    fn generate_credential_rejects_active_ephemeral_id_collision() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let public = *PublicKey::from(&StaticSecret::from([17u8; 32])).as_bytes();
        let ephemeral_id = manager
            .register_ephemeral_credential(public, vec!["ops".to_owned()])
            .unwrap();

        let error = manager
            .generate_credential_with_options(CredentialCreateOptions {
                groups: vec!["admins".to_owned()],
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(3600),
                credential_id: Some(ephemeral_id.to_string()),
                reusable: true,
            })
            .unwrap_err();

        assert_eq!(
            error,
            format!("credential_id {ephemeral_id} is already used by an ephemeral credential")
        );
        assert!(manager.is_pubkey_trusted(&public));
        assert!(manager.list_credentials().is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());
    }

    #[test]
    fn upsert_credential_rejects_dynamic_pubkey_lease_id_conflict() {
        let expiry_unix = current_unix_timestamp() + 3600;
        let (storage, lease_public) = storage_with_pubkey_only_lease(
            "lease-id",
            55,
            Some("dynamic_pubkey_lease"),
            None,
            expiry_unix,
        );
        let before = storage.serialized.lock().unwrap().clone().unwrap();
        let manager = CredentialManager::from_storage(storage.clone());
        let original_info = manager.list_credentials();
        assert_eq!(original_info.len(), 1);
        assert_eq!(
            original_info[0].source,
            CredentialSource::DynamicPubkeyLease
        );

        let replacement_secret = StaticSecret::from([88u8; 32]);
        let replacement_public = *PublicKey::from(&replacement_secret).as_bytes();
        let error = manager
            .upsert_credential(CredentialUpsertOptions {
                credential_id: "lease-id".to_owned(),
                credential_secret: BASE64_STANDARD.encode(replacement_secret.as_bytes()),
                groups: vec!["admins".to_owned()],
                allow_relay: true,
                allowed_proxy_cidrs: Vec::new(),
                expiry_unix: expiry_unix + 600,
                reusable: true,
            })
            .unwrap_err();

        assert_eq!(
            error,
            "credential_id lease-id is owned by a dynamic pubkey lease"
        );
        assert_eq!(manager.list_credentials(), original_info);
        assert!(manager.is_pubkey_trusted(&lease_public));
        assert!(!manager.is_pubkey_trusted(&replacement_public));
        assert_eq!(
            storage.serialized.lock().unwrap().as_deref(),
            Some(before.as_str())
        );
    }

    #[test]
    fn get_trusted_pubkeys_returns_sorted_by_pubkey_bytes() {
        let expiry_unix = current_unix_timestamp() + 3600;
        let populate = |reverse: bool| {
            let mgr = CredentialManager::new();
            let base_secrets = if reverse { [2u8, 1u8] } else { [1u8, 2u8] };
            for (idx, b) in base_secrets.into_iter().enumerate() {
                let secret = StaticSecret::from([b; 32]);
                mgr.upsert_credential(CredentialUpsertOptions {
                    credential_id: format!("base-{b}-{idx}"),
                    credential_secret: BASE64_STANDARD.encode(secret.as_bytes()),
                    groups: vec!["base".to_owned()],
                    allow_relay: false,
                    allowed_proxy_cidrs: Vec::new(),
                    expiry_unix,
                    reusable: true,
                })
                .unwrap();
            }

            let managed = if reverse {
                vec![
                    managed_credential("managed-b", 4, expiry_unix),
                    managed_credential("managed-a", 3, expiry_unix),
                ]
            } else {
                vec![
                    managed_credential("managed-a", 3, expiry_unix),
                    managed_credential("managed-b", 4, expiry_unix),
                ]
            };
            mgr.install_initial_managed_credentials(&managed).unwrap();

            let ephemeral_bytes = if reverse { [6u8, 5u8] } else { [5u8, 6u8] };
            for b in ephemeral_bytes {
                let public = *PublicKey::from(&StaticSecret::from([b; 32])).as_bytes();
                mgr.register_ephemeral_credential(public, vec!["ephemeral".to_owned()])
                    .unwrap();
            }

            mgr.get_trusted_pubkeys("network-secret")
                .into_iter()
                .map(|proof| proof.credential.unwrap().pubkey)
                .collect::<Vec<_>>()
        };

        let forward = populate(false);
        let reversed = populate(true);
        let mut expected = (1u8..=6u8)
            .map(|b| {
                PublicKey::from(&StaticSecret::from([b; 32]))
                    .as_bytes()
                    .to_vec()
            })
            .collect::<Vec<_>>();
        expected.sort();

        assert_eq!(forward.len(), 6);
        assert_eq!(forward, expected);
        assert_eq!(reversed, expected);
        assert!(forward.windows(2).all(|w| w[0] < w[1]));
    }

    const FAR_FUTURE_SAFE_UNIX: i64 = 253_402_300_799;

    fn pubkey_from_seed(seed: u8) -> [u8; 32] {
        *PublicKey::from(&StaticSecret::from([seed; 32])).as_bytes()
    }

    fn pubkey_register_options(
        credential_id: &str,
        seed: u8,
        expiry_unix: i64,
    ) -> CredentialPubkeyRegisterOptions {
        CredentialPubkeyRegisterOptions {
            credential_id: credential_id.to_owned(),
            public_key: pubkey_from_seed(seed),
            groups: vec!["dev".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: vec!["10.10.0.0/24".to_owned()],
            expiry_unix,
            reusable: false,
        }
    }

    fn pubkey_renew_options(
        credential_id: &str,
        seed: u8,
        expiry_unix: i64,
    ) -> CredentialPubkeyRenewOptions {
        CredentialPubkeyRenewOptions {
            credential_id: credential_id.to_owned(),
            public_key: pubkey_from_seed(seed),
            groups: vec!["dev".to_owned()],
            allow_relay: None,
            allowed_proxy_cidrs: None,
            expiry_unix,
            reusable: None,
        }
    }

    #[test]
    fn register_pubkey_credential_validates_inputs() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let now = current_unix_timestamp();

        let empty_id = CredentialPubkeyRegisterOptions {
            credential_id: "   ".to_owned(),
            ..pubkey_register_options("unused", 11, now + 3600)
        };
        assert_eq!(
            manager.register_pubkey_credential(empty_id).unwrap_err(),
            "credential_id must not be empty"
        );

        let zero_pubkey = CredentialPubkeyRegisterOptions {
            public_key: [0u8; 32],
            ..pubkey_register_options("lease-zero", 11, now + 3600)
        };
        assert_eq!(
            manager.register_pubkey_credential(zero_pubkey).unwrap_err(),
            "public_key must not be all zeros"
        );

        for bad_expiry in [0, -100, now - 1, now] {
            let expired = pubkey_register_options("lease-expired", 11, bad_expiry);
            assert_eq!(
                manager.register_pubkey_credential(expired).unwrap_err(),
                "expiry_unix must be in the future"
            );
        }

        let infinite_expiry = pubkey_register_options("lease-inf", 11, i64::MAX);
        assert!(
            manager
                .register_pubkey_credential(infinite_expiry)
                .unwrap_err()
                .contains("finite")
        );

        let bad_cidr = CredentialPubkeyRegisterOptions {
            allowed_proxy_cidrs: vec!["not-a-cidr".to_owned()],
            ..pubkey_register_options("lease-cidr", 11, now + 3600)
        };
        assert!(
            manager
                .register_pubkey_credential(bad_cidr)
                .unwrap_err()
                .contains("invalid allowed_proxy_cidr")
        );

        assert!(manager.list_credentials().is_empty());
        assert!(storage.serialized.lock().unwrap().is_none());
    }

    #[test]
    fn register_and_renew_support_far_future_timestamp_round_trip() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let pubkey = pubkey_from_seed(15);

        let opts = pubkey_register_options("homelab-static", 15, FAR_FUTURE_SAFE_UNIX);
        assert!(manager.register_pubkey_credential(opts.clone()).unwrap());
        assert!(manager.is_pubkey_trusted(&pubkey));

        let listed = manager.list_credentials();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].credential_id, "homelab-static");
        assert_eq!(listed[0].expiry_unix, FAR_FUTURE_SAFE_UNIX);
        assert_eq!(listed[0].source, CredentialSource::DynamicPubkeyLease);

        let trusted = manager.get_trusted_pubkeys("network-secret");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().expiry_unix,
            FAR_FUTURE_SAFE_UNIX
        );

        // Reload from storage preserves far-future expiry in state.base.
        let reloaded = CredentialManager::from_storage(storage.clone());
        assert!(reloaded.is_pubkey_trusted(&pubkey));
        assert_eq!(
            reloaded.list_credentials()[0].expiry_unix,
            FAR_FUTURE_SAFE_UNIX
        );

        // Renewing to far-future timestamp updates groups cleanly, while i64::MAX is rejected.
        assert!(
            reloaded
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    groups: vec!["homelab".to_owned()],
                    ..pubkey_renew_options("homelab-static", 15, FAR_FUTURE_SAFE_UNIX)
                })
                .unwrap()
        );
        assert_eq!(
            reloaded.list_credentials()[0].groups,
            vec!["homelab".to_owned()]
        );
        assert_eq!(
            reloaded.list_credentials()[0].expiry_unix,
            FAR_FUTURE_SAFE_UNIX
        );
        assert!(
            reloaded
                .renew_pubkey_credential(pubkey_renew_options("homelab-static", 15, i64::MAX))
                .unwrap_err()
                .contains("finite")
        );
        assert_eq!(
            CredentialManager::from_storage(storage).list_credentials()[0].expiry_unix,
            FAR_FUTURE_SAFE_UNIX
        );
    }

    #[test]
    fn register_pubkey_credential_persists_noop_updates_same_key_rejects_key_swap_and_revokes() {
        let now = current_unix_timestamp();
        let initial_expiry = now + 3600;
        let pubkey_a = pubkey_from_seed(21);
        let pubkey_b = pubkey_from_seed(22);

        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());

        let mut opts = pubkey_register_options(" lease-alpha ", 21, initial_expiry);
        opts.allowed_proxy_cidrs = vec![" 10.10.0.0/24 ".to_owned()];

        assert!(manager.register_pubkey_credential(opts.clone()).unwrap());
        assert!(manager.is_pubkey_trusted(&pubkey_a));

        let listed = manager.list_credentials();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].credential_id, "lease-alpha");
        assert_eq!(listed[0].groups, vec!["dev".to_owned()]);
        assert!(!listed[0].allow_relay);
        assert_eq!(listed[0].allowed_proxy_cidrs, vec!["10.10.0.0/24"]);
        assert_eq!(listed[0].reusable, Some(false));
        assert_eq!(listed[0].expiry_unix, initial_expiry);
        assert_eq!(listed[0].source, CredentialSource::DynamicPubkeyLease);
        assert_eq!(listed[0].public_key_fingerprint.len(), 64);

        let trusted = manager.get_trusted_pubkeys("network-secret");
        assert_eq!(trusted.len(), 1);
        let trusted_cred = trusted[0].credential.as_ref().unwrap();
        assert_eq!(trusted_cred.pubkey, pubkey_a);
        assert_eq!(trusted_cred.reusable, Some(false));

        // Verify persisted JSON schema: flat map, no "secret", explicit source.
        let serialized_before = storage.serialized.lock().unwrap().clone().unwrap();
        let mut snapshot: serde_json::Value = serde_json::from_str(&serialized_before).unwrap();
        assert!(snapshot["lease-alpha"].get("secret").is_none());
        assert_eq!(snapshot["lease-alpha"]["source"], "dynamic_pubkey_lease");
        assert_eq!(snapshot["lease-alpha"]["reusable"], false);

        // Identical register returns Ok(false) and does not rewrite storage.
        assert!(!manager.register_pubkey_credential(opts).unwrap());
        assert_eq!(
            storage.serialized.lock().unwrap().as_deref(),
            Some(serialized_before.as_str())
        );

        // Backdate created_at_unix in storage, reload, then re-register with same pubkey:
        // created_at_unix must be preserved.
        let original_created_at = now - 500;
        snapshot["lease-alpha"]["created_at_unix"] = serde_json::json!(original_created_at);
        *storage.serialized.lock().unwrap() = Some(serde_json::to_string(&snapshot).unwrap());
        let reloaded = CredentialManager::from_storage(storage.clone());

        let updated_same_key = CredentialPubkeyRegisterOptions {
            credential_id: "lease-alpha".to_owned(),
            public_key: pubkey_a,
            groups: vec!["dev".to_owned(), "ops".to_owned()],
            allow_relay: true,
            allowed_proxy_cidrs: vec!["10.10.0.0/24".to_owned()],
            expiry_unix: initial_expiry + 1800,
            reusable: false,
        };
        assert!(
            reloaded
                .register_pubkey_credential(updated_same_key)
                .unwrap()
        );
        let after_update_str = storage.serialized.lock().unwrap().clone().unwrap();
        let after_update: serde_json::Value = serde_json::from_str(&after_update_str).unwrap();
        assert_eq!(
            after_update["lease-alpha"]["created_at_unix"],
            original_created_at
        );
        assert_eq!(
            after_update["lease-alpha"]["expiry_unix"],
            initial_expiry + 1800
        );
        assert_eq!(
            reloaded.list_credentials()[0].groups,
            vec!["dev".to_owned(), "ops".to_owned()]
        );

        // Active lease ID with a DIFFERENT pubkey must be rejected (no silent key swap).
        let key_swap = CredentialPubkeyRegisterOptions {
            credential_id: "lease-alpha".to_owned(),
            public_key: pubkey_b,
            groups: vec!["ops".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            expiry_unix: initial_expiry + 3600,
            reusable: true,
        };
        assert_eq!(
            reloaded.register_pubkey_credential(key_swap).unwrap_err(),
            "credential_id lease-alpha is already registered to a different public key"
        );
        assert!(reloaded.is_pubkey_trusted(&pubkey_a));
        assert!(!reloaded.is_pubkey_trusted(&pubkey_b));
        assert_eq!(
            storage.serialized.lock().unwrap().as_deref(),
            Some(after_update_str.as_str())
        );

        // Persistence round-trip and revoke_credential support.
        let reloaded_again = CredentialManager::from_storage(storage.clone());
        assert_eq!(reloaded_again.list_credentials().len(), 1);
        assert_eq!(
            reloaded_again.list_credentials()[0].source,
            CredentialSource::DynamicPubkeyLease
        );
        assert!(reloaded_again.revoke_credential("lease-alpha").unwrap());
        assert!(!reloaded_again.is_pubkey_trusted(&pubkey_a));
        assert!(
            CredentialManager::from_storage(storage.clone())
                .list_credentials()
                .is_empty()
        );

        // Once revoked, registering the same ID with a brand-new key is allowed.
        assert!(
            reloaded_again
                .register_pubkey_credential(pubkey_register_options(
                    "lease-alpha",
                    22,
                    initial_expiry + 3600,
                ))
                .unwrap()
        );
        assert!(reloaded_again.is_pubkey_trusted(&pubkey_b));
        assert_eq!(
            CredentialManager::from_storage(storage)
                .list_credentials()
                .len(),
            1
        );
    }

    #[test]
    fn register_pubkey_credential_rejects_id_and_pubkey_conflicts_across_domains() {
        let now = current_unix_timestamp();
        let expiry_unix = now + 3600;
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());

        // Populate one active ConfigManaged, one expired ConfigManaged, one LocalGenerated,
        // one active DynamicPubkeyLease, and one ephemeral credential.
        let active_managed = managed_credential("managed-active", 31, expiry_unix);
        let expired_managed = managed_credential("managed-expired", 32, now - 10);
        manager
            .install_initial_managed_credentials(&[active_managed, expired_managed])
            .unwrap();

        let generated = manager.generate_credential_with_id(
            vec!["local".to_owned()],
            false,
            Vec::new(),
            Duration::from_secs(3600),
            Some("local-id".to_owned()),
        );
        let local_secret: [u8; 32] = BASE64_STANDARD
            .decode(&generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let local_pubkey = *PublicKey::from(&StaticSecret::from(local_secret)).as_bytes();

        assert!(
            manager
                .register_pubkey_credential(pubkey_register_options("lease-1", 33, expiry_unix))
                .unwrap()
        );

        let ephemeral_pubkey = pubkey_from_seed(34);
        let ephemeral_id = manager
            .register_ephemeral_credential(ephemeral_pubkey, vec!["attached".to_owned()])
            .unwrap();

        let snapshot_before = storage.serialized.lock().unwrap().clone();

        // 1. ConfigManaged ID conflict (both active and expired managed IDs are owned by config).
        for managed_id in ["managed-active", "managed-expired"] {
            let err = manager
                .register_pubkey_credential(pubkey_register_options(managed_id, 40, expiry_unix))
                .unwrap_err();
            assert_eq!(
                err,
                format!("credential_id {managed_id} is managed by configuration")
            );
        }

        // 2. LocalGenerated ID conflict.
        let err = manager
            .register_pubkey_credential(pubkey_register_options("local-id", 41, expiry_unix))
            .unwrap_err();
        assert_eq!(
            err,
            "credential_id local-id is owned by a secret-backed credential"
        );

        // 3. Active ephemeral UUID ID conflict.
        let err = manager
            .register_pubkey_credential(pubkey_register_options(
                &ephemeral_id.to_string(),
                42,
                expiry_unix,
            ))
            .unwrap_err();
        assert_eq!(
            err,
            format!("credential_id {ephemeral_id} is already used by an ephemeral credential")
        );

        // 4. Pubkey conflict against another active DynamicPubkeyLease, LocalGenerated,
        // ConfigManaged (both active and expired config-reserved entries), and ephemeral.
        let active_managed_pubkey = pubkey_from_seed(31);
        let expired_managed_pubkey = pubkey_from_seed(32);
        for (conflict_id, conflict_pubkey) in [
            ("lease-dup-dynamic", pubkey_from_seed(33)),
            ("lease-dup-local", local_pubkey),
            ("lease-dup-managed-active", active_managed_pubkey),
            ("lease-dup-managed-expired", expired_managed_pubkey),
            ("lease-dup-ephemeral", ephemeral_pubkey),
        ] {
            let err = manager
                .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                    public_key: conflict_pubkey,
                    ..pubkey_register_options(conflict_id, 43, expiry_unix)
                })
                .unwrap_err();
            assert_eq!(
                err,
                "credential public key is already bound to another active credential_id"
            );
        }

        // No rejected call mutated storage.
        assert_eq!(storage.serialized.lock().unwrap().clone(), snapshot_before);

        // Revoking a ConfigManaged ID returns Ok(false) and keeps it intact.
        assert!(!manager.revoke_credential("managed-active").unwrap());
        assert!(manager.is_pubkey_trusted(&active_managed_pubkey));

        // Expired base entry (LocalGenerated) is pruned and its ID/pubkey can be registered.
        let expired_local = manager.generate_credential_with_id(
            Vec::new(),
            false,
            Vec::new(),
            Duration::from_secs(0),
            Some("expired-local-id".to_owned()),
        );
        let expired_local_secret: [u8; 32] = BASE64_STANDARD
            .decode(&expired_local.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let expired_local_pubkey =
            *PublicKey::from(&StaticSecret::from(expired_local_secret)).as_bytes();
        assert!(
            manager
                .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                    credential_id: "expired-local-id".to_owned(),
                    public_key: expired_local_pubkey,
                    groups: vec!["reclaimed".to_owned()],
                    allow_relay: false,
                    allowed_proxy_cidrs: Vec::new(),
                    expiry_unix,
                    reusable: false,
                })
                .unwrap()
        );
        assert!(manager.is_pubkey_trusted(&expired_local_pubkey));
    }

    #[test]
    fn register_and_renew_reject_pending_managed_conflicts() {
        let now = current_unix_timestamp();
        let expiry_unix = now + 3600;
        let manager = CredentialManager::new();
        let pending = managed_credential("pending-managed", 61, expiry_unix);
        let pending_pubkey = pubkey_from_seed(61);
        let pending_entries =
            CredentialManager::build_managed_entries(std::slice::from_ref(&pending)).unwrap();
        manager.state.lock().unwrap().pending_managed = Some(pending_entries);

        let id_err = manager
            .register_pubkey_credential(pubkey_register_options("pending-managed", 62, expiry_unix))
            .unwrap_err();
        assert_eq!(
            id_err,
            "credential_id pending-managed is managed by configuration"
        );

        let key_err = manager
            .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                public_key: pending_pubkey,
                ..pubkey_register_options("other-lease", 62, expiry_unix)
            })
            .unwrap_err();
        assert_eq!(
            key_err,
            "credential public key is already bound to another active credential_id"
        );

        let renew_id_err = manager
            .renew_pubkey_credential(pubkey_renew_options("pending-managed", 61, expiry_unix))
            .unwrap_err();
        assert_eq!(
            renew_id_err,
            "credential_id pending-managed is managed by configuration and cannot be renewed"
        );

        manager.state.lock().unwrap().pending_managed = None;
        assert!(
            manager
                .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                    public_key: pending_pubkey,
                    ..pubkey_register_options("pending-managed", 62, expiry_unix)
                })
                .unwrap()
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn register_pubkey_credential_rejects_validated_pending_managed_conflicts() {
        let now = current_unix_timestamp();
        let expiry_unix = now + 3600;
        let manager = CredentialManager::new();
        let pending = managed_credential("pending-managed", 61, expiry_unix);
        let pending_pubkey = pubkey_from_seed(61);

        let replacement = manager
            .validate_managed_credentials(std::slice::from_ref(&pending))
            .unwrap();

        let id_err = manager
            .register_pubkey_credential(pubkey_register_options("pending-managed", 62, expiry_unix))
            .unwrap_err();
        assert_eq!(
            id_err,
            "credential_id pending-managed is managed by configuration"
        );

        let key_err = manager
            .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                public_key: pending_pubkey,
                ..pubkey_register_options("other-lease", 62, expiry_unix)
            })
            .unwrap_err();
        assert_eq!(
            key_err,
            "credential public key is already bound to another active credential_id"
        );

        let renew_err = manager
            .renew_pubkey_credential(pubkey_renew_options("pending-managed", 61, expiry_unix))
            .unwrap_err();
        assert!(
            renew_err.contains("managed by configuration"),
            "{renew_err}"
        );

        drop(replacement);
        assert!(
            manager
                .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                    public_key: pending_pubkey,
                    ..pubkey_register_options("pending-managed", 62, expiry_unix)
                })
                .unwrap()
        );
    }

    #[test]
    fn renew_pubkey_credential_strictly_updates_active_lease_and_never_resurrects() {
        let now = current_unix_timestamp();
        let initial_expiry = now + 1800;
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());

        // Set up one active DynamicPubkeyLease, one ConfigManaged, one LocalGenerated,
        // and one ephemeral credential.
        let lease_pubkey = pubkey_from_seed(75);
        assert!(
            manager
                .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                    credential_id: "lease-renew".to_owned(),
                    public_key: lease_pubkey,
                    groups: vec!["group-a".to_owned(), "group-b".to_owned()],
                    allow_relay: true,
                    allowed_proxy_cidrs: vec!["10.10.0.0/24".to_owned()],
                    expiry_unix: initial_expiry,
                    reusable: true,
                })
                .unwrap()
        );
        manager
            .install_initial_managed_credentials(&[managed_credential(
                "managed-id",
                76,
                initial_expiry,
            )])
            .unwrap();
        let local = manager.generate_credential_with_id(
            vec!["local".to_owned()],
            false,
            Vec::new(),
            Duration::from_secs(3600),
            Some("local-id".to_owned()),
        );
        let local_secret: [u8; 32] = BASE64_STANDARD
            .decode(&local.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let local_pubkey = *PublicKey::from(&StaticSecret::from(local_secret)).as_bytes();
        let ephemeral_pubkey = pubkey_from_seed(77);

        // Backdate created_at_unix in storage and reload to prove renew preserves created_at_unix.
        let original_created_at = now - 600;
        {
            let mut snapshot: serde_json::Value =
                serde_json::from_str(storage.serialized.lock().unwrap().as_deref().unwrap())
                    .unwrap();
            snapshot["lease-renew"]["created_at_unix"] = serde_json::json!(original_created_at);
            *storage.serialized.lock().unwrap() = Some(serde_json::to_string(&snapshot).unwrap());
        }
        let manager = CredentialManager::from_storage(storage.clone());
        manager
            .install_initial_managed_credentials(&[managed_credential(
                "managed-id",
                76,
                initial_expiry,
            )])
            .unwrap();
        let ephemeral_id = manager
            .register_ephemeral_credential(ephemeral_pubkey, vec!["attached".to_owned()])
            .unwrap();

        // 1. Input validation errors.
        assert_eq!(
            manager
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    credential_id: "   ".to_owned(),
                    ..pubkey_renew_options("lease-renew", 75, now + 3600)
                })
                .unwrap_err(),
            "credential_id must not be empty"
        );
        assert_eq!(
            manager
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    public_key: [0u8; 32],
                    ..pubkey_renew_options("lease-renew", 75, now + 3600)
                })
                .unwrap_err(),
            "public_key must not be all zeros"
        );
        for bad_expiry in [0, -1, now - 1, now] {
            assert_eq!(
                manager
                    .renew_pubkey_credential(pubkey_renew_options("lease-renew", 75, bad_expiry))
                    .unwrap_err(),
                "expiry_unix must be in the future"
            );
        }
        assert!(
            manager
                .renew_pubkey_credential(pubkey_renew_options("lease-renew", 75, i64::MAX))
                .unwrap_err()
                .contains("finite")
        );
        assert!(
            manager
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    allowed_proxy_cidrs: Some(vec!["invalid-cidr".to_owned()]),
                    ..pubkey_renew_options("lease-renew", 75, now + 3600)
                })
                .unwrap_err()
                .contains("invalid allowed_proxy_cidr")
        );

        // 2. Non-existent, wrong-domain, and mismatched-pubkey calls fail cleanly.
        assert!(
            manager
                .renew_pubkey_credential(pubkey_renew_options("missing-lease", 78, now + 3600))
                .unwrap_err()
                .contains("does not exist or has been revoked")
        );
        assert!(!manager.is_pubkey_trusted(&pubkey_from_seed(78)));

        assert!(
            manager
                .renew_pubkey_credential(pubkey_renew_options("managed-id", 76, now + 3600))
                .unwrap_err()
                .contains("managed by configuration")
        );
        assert!(
            manager
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    credential_id: "local-id".to_owned(),
                    public_key: local_pubkey,
                    groups: vec!["x".to_owned()],
                    allow_relay: None,
                    allowed_proxy_cidrs: None,
                    expiry_unix: now + 3600,
                    reusable: None,
                })
                .unwrap_err()
                .contains("secret-backed credential")
        );
        assert!(
            manager
                .renew_pubkey_credential(pubkey_renew_options(
                    &ephemeral_id.to_string(),
                    77,
                    now + 3600,
                ))
                .unwrap_err()
                .contains("ephemeral credential")
        );
        assert!(
            manager
                .renew_pubkey_credential(pubkey_renew_options("lease-renew", 79, now + 3600))
                .unwrap_err()
                .contains("public_key does not match")
        );
        assert!(!manager.is_pubkey_trusted(&pubkey_from_seed(79)));

        // 3. Partial renew preserves omitted optional fields and created_at_unix.
        let renewed_expiry = initial_expiry + 1800;
        let partial_opts = CredentialPubkeyRenewOptions {
            credential_id: " lease-renew ".to_owned(),
            public_key: lease_pubkey,
            groups: vec!["group-b".to_owned()],
            allow_relay: None,
            allowed_proxy_cidrs: None,
            expiry_unix: renewed_expiry,
            reusable: None,
        };
        assert!(
            manager
                .renew_pubkey_credential(partial_opts.clone())
                .unwrap()
        );
        let after_partial_str = storage.serialized.lock().unwrap().clone().unwrap();
        let after_partial: serde_json::Value = serde_json::from_str(&after_partial_str).unwrap();
        assert_eq!(
            after_partial["lease-renew"]["created_at_unix"],
            original_created_at
        );
        assert_eq!(after_partial["lease-renew"]["expiry_unix"], renewed_expiry);
        let info = manager
            .list_credentials()
            .into_iter()
            .find(|c| c.credential_id == "lease-renew")
            .unwrap();
        assert_eq!(info.groups, vec!["group-b".to_owned()]);
        assert!(info.allow_relay);
        assert_eq!(info.allowed_proxy_cidrs, vec!["10.10.0.0/24"]);
        assert_eq!(info.reusable, Some(true));
        assert_eq!(info.source, CredentialSource::DynamicPubkeyLease);

        // Identical renew is a no-op (Ok(false), no storage rewrite).
        assert!(!manager.renew_pubkey_credential(partial_opts).unwrap());
        assert_eq!(
            storage.serialized.lock().unwrap().as_deref(),
            Some(after_partial_str.as_str())
        );

        // 4. Explicit optional overrides update allow_relay, allowed_proxy_cidrs (including clear), and reusable.
        assert!(
            manager
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    credential_id: "lease-renew".to_owned(),
                    public_key: lease_pubkey,
                    groups: Vec::new(),
                    allow_relay: Some(false),
                    allowed_proxy_cidrs: Some(Vec::new()),
                    expiry_unix: renewed_expiry + 600,
                    reusable: Some(false),
                })
                .unwrap()
        );
        let reloaded = CredentialManager::from_storage(storage.clone());
        let reloaded_info = reloaded
            .list_credentials()
            .into_iter()
            .find(|c| c.credential_id == "lease-renew")
            .unwrap();
        assert!(reloaded_info.groups.is_empty());
        assert!(!reloaded_info.allow_relay);
        assert!(reloaded_info.allowed_proxy_cidrs.is_empty());
        assert_eq!(reloaded_info.reusable, Some(false));
        assert_eq!(reloaded_info.expiry_unix, renewed_expiry + 600);

        // 5. Post-revoke renew MUST FAIL and NEVER resurrect the revoked lease.
        assert!(reloaded.revoke_credential("lease-renew").unwrap());
        assert!(!reloaded.is_pubkey_trusted(&lease_pubkey));
        let post_revoke_storage = storage.serialized.lock().unwrap().clone();
        let err = reloaded
            .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                credential_id: "lease-renew".to_owned(),
                public_key: lease_pubkey,
                groups: vec!["resurrected".to_owned()],
                allow_relay: Some(true),
                allowed_proxy_cidrs: Some(vec!["10.0.0.0/8".to_owned()]),
                expiry_unix: now + 7200,
                reusable: Some(false),
            })
            .unwrap_err();
        assert!(err.contains("does not exist or has been revoked"), "{err}");
        assert!(!reloaded.is_pubkey_trusted(&lease_pubkey));
        assert!(
            reloaded
                .list_credentials()
                .iter()
                .all(|c| c.credential_id != "lease-renew")
        );
        assert_eq!(
            storage.serialized.lock().unwrap().clone(),
            post_revoke_storage
        );
        assert!(!CredentialManager::from_storage(storage).is_pubkey_trusted(&lease_pubkey));
    }

    #[test]
    fn renew_pubkey_credential_rejects_expired_lease_before_and_after_prune() {
        let now = current_unix_timestamp();
        let (storage, expired_pubkey) = storage_with_pubkey_only_lease(
            "expired-lease",
            80,
            Some("dynamic_pubkey_lease"),
            None,
            now - 5,
        );
        let before = storage.serialized.lock().unwrap().clone();
        let manager = CredentialManager::from_storage(storage.clone());
        assert!(!manager.is_pubkey_trusted(&expired_pubkey));
        assert!(manager.list_credentials().is_empty());

        // Before remove_expired_credentials(): expired entry is still in state.base and MUST be rejected.
        let err = manager
            .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                credential_id: "expired-lease".to_owned(),
                public_key: expired_pubkey,
                groups: vec!["zombie".to_owned()],
                allow_relay: None,
                allowed_proxy_cidrs: None,
                expiry_unix: now + 3600,
                reusable: None,
            })
            .unwrap_err();
        assert!(err.contains("has expired"), "{err}");
        assert!(!manager.is_pubkey_trusted(&expired_pubkey));
        assert!(manager.list_credentials().is_empty());
        assert_eq!(storage.serialized.lock().unwrap().clone(), before);

        // After remove_expired_credentials(): pruned from state.base and MUST STILL be rejected.
        assert!(manager.remove_expired_credentials());
        let err = manager
            .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                credential_id: "expired-lease".to_owned(),
                public_key: expired_pubkey,
                groups: vec!["zombie".to_owned()],
                allow_relay: None,
                allowed_proxy_cidrs: None,
                expiry_unix: now + 3600,
                reusable: None,
            })
            .unwrap_err();
        assert!(err.contains("does not exist or has been revoked"), "{err}");
        assert!(!manager.is_pubkey_trusted(&expired_pubkey));
        assert!(manager.list_credentials().is_empty());
        assert!(!CredentialManager::from_storage(storage).is_pubkey_trusted(&expired_pubkey));
    }

    #[test]
    fn register_and_renew_can_retry_after_storage_failure() {
        let now = current_unix_timestamp();
        let storage = Arc::new(FailOnceCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let options = pubkey_register_options("retry-lease", 71, now + 3600);

        assert!(manager.register_pubkey_credential(options.clone()).is_err());
        assert!(manager.list_credentials().is_empty());
        assert!(!manager.is_pubkey_trusted(&options.public_key));

        assert!(manager.register_pubkey_credential(options.clone()).unwrap());
        assert!(manager.is_pubkey_trusted(&options.public_key));
        assert_eq!(
            CredentialManager::from_storage(storage.clone())
                .list_credentials()
                .len(),
            1
        );

        // Storage failure during renew must leave in-memory lease unchanged and allow retry.
        *storage.fail_next_store.lock().unwrap() = true;
        let renew_opts = CredentialPubkeyRenewOptions {
            groups: vec!["renewed".to_owned()],
            ..pubkey_renew_options("retry-lease", 71, now + 7200)
        };
        assert!(manager.renew_pubkey_credential(renew_opts.clone()).is_err());
        assert_eq!(manager.list_credentials()[0].groups, vec!["dev".to_owned()]);
        assert_eq!(manager.list_credentials()[0].expiry_unix, now + 3600);

        assert!(manager.renew_pubkey_credential(renew_opts).unwrap());
        assert_eq!(
            manager.list_credentials()[0].groups,
            vec!["renewed".to_owned()]
        );
        assert_eq!(
            CredentialManager::from_storage(storage).list_credentials()[0].expiry_unix,
            now + 7200
        );
    }

    #[test]
    fn normalize_loaded_entries_is_fail_closed_and_legacy_compatible() {
        let now = current_unix_timestamp();
        let expiry_unix = now + 3600;
        let valid_pubkey_b64 = BASE64_STANDARD.encode(pubkey_from_seed(81));
        let valid_secret_b64 = BASE64_STANDARD.encode([81u8; 32]);

        // Fail-closed cases: malformed pubkey, wrong length, zero pubkey, empty ID,
        // source == config_managed, dynamic_pubkey_lease with secret, local_generated without secret.
        let invalid_snapshots = [
            serde_json::json!({
                "bad-b64": {
                    "pubkey": "!!!not-base64!!!",
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now
                }
            }),
            serde_json::json!({
                "short-key": {
                    "pubkey": BASE64_STANDARD.encode([1u8; 31]),
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now
                }
            }),
            serde_json::json!({
                "zero-key": {
                    "pubkey": BASE64_STANDARD.encode([0u8; 32]),
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now
                }
            }),
            serde_json::json!({
                "   ": {
                    "pubkey": valid_pubkey_b64,
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now
                }
            }),
            serde_json::json!({
                "forged-managed": {
                    "pubkey": valid_pubkey_b64,
                    "secret": valid_secret_b64,
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now,
                    "source": "config_managed"
                }
            }),
            serde_json::json!({
                "lease-with-secret": {
                    "pubkey": valid_pubkey_b64,
                    "secret": valid_secret_b64,
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now,
                    "source": "dynamic_pubkey_lease"
                }
            }),
            serde_json::json!({
                "local-without-secret": {
                    "pubkey": valid_pubkey_b64,
                    "groups": [],
                    "allow_relay": false,
                    "allowed_proxy_cidrs": [],
                    "expiry_unix": expiry_unix,
                    "created_at_unix": now,
                    "source": "local_generated"
                }
            }),
        ];

        for snapshot in invalid_snapshots {
            let serialized = serde_json::to_string(&snapshot).unwrap();
            let storage = Arc::new(MemoryCredentialStorage {
                serialized: Mutex::new(Some(serialized.clone())),
            });
            let manager = CredentialManager::from_storage(storage.clone());
            assert!(manager.list_credentials().is_empty());
            assert!(
                manager
                    .register_pubkey_credential(pubkey_register_options(
                        "new-lease",
                        82,
                        expiry_unix,
                    ))
                    .is_err()
            );
            assert!(
                manager
                    .renew_pubkey_credential(pubkey_renew_options("new-lease", 82, expiry_unix))
                    .is_err()
            );
            assert!(manager.install_initial_managed_credentials(&[]).is_err());
            assert_eq!(
                storage.serialized.lock().unwrap().as_deref(),
                Some(serialized.as_str())
            );
        }

        // Backward-compatible legacy JSON without "source" (and legacy missing "reusable").
        let pubkey_local = pubkey_from_seed(83);
        let pubkey_lease = pubkey_from_seed(84);
        let legacy_snapshot = serde_json::json!({
            "legacy-local": {
                "pubkey": BASE64_STANDARD.encode(pubkey_local),
                "secret": BASE64_STANDARD.encode([83u8; 32]),
                "groups": ["legacy"],
                "allow_relay": false,
                "allowed_proxy_cidrs": [" 10.0.0.0/24 "],
                "expiry_unix": expiry_unix,
                "created_at_unix": now
            },
            "legacy-pubkey-only": {
                "pubkey": BASE64_STANDARD.encode(pubkey_lease),
                "groups": ["lease"],
                "allow_relay": false,
                "allowed_proxy_cidrs": [],
                "reusable": false,
                "expiry_unix": expiry_unix,
                "created_at_unix": now
            }
        });
        let storage = Arc::new(MemoryCredentialStorage {
            serialized: Mutex::new(Some(serde_json::to_string(&legacy_snapshot).unwrap())),
        });
        let manager = CredentialManager::from_storage(storage);
        let listed = manager.list_credentials();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].credential_id, "legacy-local");
        assert_eq!(listed[0].source, CredentialSource::LocalGenerated);
        assert_eq!(listed[0].reusable, Some(true));
        assert_eq!(listed[0].allowed_proxy_cidrs, vec!["10.0.0.0/24"]);
        assert_eq!(listed[1].credential_id, "legacy-pubkey-only");
        assert_eq!(listed[1].source, CredentialSource::DynamicPubkeyLease);
        assert_eq!(listed[1].reusable, Some(false));

        // Legacy pubkey-only entry works seamlessly with register (no-op) and renew.
        assert!(
            !manager
                .register_pubkey_credential(CredentialPubkeyRegisterOptions {
                    credential_id: "legacy-pubkey-only".to_owned(),
                    public_key: pubkey_lease,
                    groups: vec!["lease".to_owned()],
                    allow_relay: false,
                    allowed_proxy_cidrs: Vec::new(),
                    expiry_unix,
                    reusable: false,
                })
                .unwrap()
        );
        assert!(
            manager
                .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                    credential_id: "legacy-pubkey-only".to_owned(),
                    public_key: pubkey_lease,
                    groups: vec!["lease-renewed".to_owned()],
                    allow_relay: None,
                    allowed_proxy_cidrs: None,
                    expiry_unix: expiry_unix + 600,
                    reusable: None,
                })
                .unwrap()
        );
        assert_eq!(
            manager
                .list_credentials()
                .into_iter()
                .find(|c| c.credential_id == "legacy-pubkey-only")
                .unwrap()
                .groups,
            vec!["lease-renewed".to_owned()]
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn managed_credentials_hot_reload_never_deletes_dynamic_lease_or_local_generated() {
        let now = current_unix_timestamp();
        let expiry_unix = now + 3600;
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());

        let local = manager.generate_credential_with_id(
            vec!["local".to_owned()],
            false,
            Vec::new(),
            Duration::from_secs(3600),
            Some("local-cred".to_owned()),
        );
        let lease_opts = pubkey_register_options("dynamic-lease", 91, expiry_unix);
        assert!(
            manager
                .register_pubkey_credential(lease_opts.clone())
                .unwrap()
        );
        let persisted_before = storage.serialized.lock().unwrap().clone();

        // Install initial managed credential.
        manager
            .install_initial_managed_credentials(&[managed_credential(
                "managed-1",
                92,
                expiry_unix,
            )])
            .unwrap();
        assert_eq!(manager.list_credentials().len(), 3);

        // Hot-reload replaces managed-1 with managed-2, leaving local and dynamic lease untouched.
        let replacement = manager
            .validate_managed_credentials(&[managed_credential("managed-2", 93, expiry_unix)])
            .unwrap();
        assert!(CredentialManager::install_managed_credentials(replacement));
        let listed = manager.list_credentials();
        assert_eq!(
            listed
                .iter()
                .map(|c| (c.credential_id.as_str(), c.source))
                .collect::<Vec<_>>(),
            vec![
                ("dynamic-lease", CredentialSource::DynamicPubkeyLease),
                ("local-cred", CredentialSource::LocalGenerated),
                ("managed-2", CredentialSource::ConfigManaged),
            ]
        );

        // Hot-reload to empty managed list removes only ConfigManaged.
        let empty_replacement = manager.validate_managed_credentials(&[]).unwrap();
        assert!(CredentialManager::install_managed_credentials(
            empty_replacement
        ));
        let listed = manager.list_credentials();
        assert_eq!(
            listed
                .iter()
                .map(|c| (c.credential_id.as_str(), c.source))
                .collect::<Vec<_>>(),
            vec![
                ("dynamic-lease", CredentialSource::DynamicPubkeyLease),
                ("local-cred", CredentialSource::LocalGenerated),
            ]
        );
        assert!(manager.is_pubkey_trusted(&lease_opts.public_key));
        assert_eq!(storage.serialized.lock().unwrap().clone(), persisted_before);

        // Hot-reload conflicting with dynamic lease ID or pubkey is rejected without mutating state.
        let id_conflict = managed_credential("dynamic-lease", 94, expiry_unix);
        assert!(
            manager
                .validate_managed_credentials(&[id_conflict])
                .err()
                .unwrap()
                .contains("already owned by the credential file")
        );
        let pubkey_conflict = ManagedCredentialConfig {
            credential_id: "managed-dup-key".to_owned(),
            credential_secret: BASE64_STANDARD.encode([91u8; 32]),
            ..managed_credential("managed-dup-key", 91, expiry_unix)
        };
        assert_eq!(
            manager
                .validate_managed_credentials(&[pubkey_conflict])
                .err()
                .unwrap(),
            "credential public key is already registered"
        );
        assert!(
            manager
                .list_credentials()
                .iter()
                .any(|c| c.credential_id == local.credential_id)
        );
        assert!(manager.is_pubkey_trusted(&lease_opts.public_key));
    }
}
