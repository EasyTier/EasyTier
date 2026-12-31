//! Independent PR1 contract tests for `CredentialManager` domain isolation and
//! backward-compatible flat `credential_file` JSON handling.
//!
//! These tests are authored against `crate::peers::credential_manager`
//! contract from the M0 spec lock and live in-crate so they can access `pub(crate)` items directly.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    config::toml::ManagedCredentialConfig,
    peers::credential_manager::{
        CredentialCreateOptions, CredentialManager, CredentialPubkeyRegisterOptions,
        CredentialPubkeyRenewOptions, CredentialSource, CredentialStorage, CredentialUpsertOptions,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde_json::{Value, json};
use x25519_dalek::{PublicKey, StaticSecret};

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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn secret_b64(secret_byte: u8) -> String {
    BASE64_STANDARD.encode([secret_byte; 32])
}

fn pubkey_of(secret_byte: u8) -> [u8; 32] {
    *PublicKey::from(&StaticSecret::from([secret_byte; 32])).as_bytes()
}

fn pubkey_b64(pubkey: &[u8; 32]) -> String {
    BASE64_STANDARD.encode(pubkey)
}

fn pubkey_from_secret_b64(secret: &str) -> [u8; 32] {
    let bytes: [u8; 32] = BASE64_STANDARD.decode(secret).unwrap().try_into().unwrap();
    *PublicKey::from(&StaticSecret::from(bytes)).as_bytes()
}

fn renew_options(
    credential_id: &str,
    public_key: [u8; 32],
    expiry_unix: i64,
) -> CredentialPubkeyRenewOptions {
    CredentialPubkeyRenewOptions {
        credential_id: credential_id.to_owned(),
        public_key,
        groups: vec!["renewed".to_owned()],
        allow_relay: Some(true),
        allowed_proxy_cidrs: Some(vec!["10.30.0.0/24".to_owned()]),
        expiry_unix,
        reusable: Some(true),
    }
}

fn managed_credential(
    credential_id: &str,
    secret_byte: u8,
    expiry_unix: i64,
) -> ManagedCredentialConfig {
    ManagedCredentialConfig {
        credential_id: credential_id.to_owned(),
        credential_secret: secret_b64(secret_byte),
        groups: vec!["managed".to_owned()],
        allow_relay: false,
        allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
        expiry_unix,
        reusable: true,
    }
}

fn register_options(
    credential_id: &str,
    public_key: [u8; 32],
    expiry_unix: i64,
) -> CredentialPubkeyRegisterOptions {
    CredentialPubkeyRegisterOptions {
        credential_id: credential_id.to_owned(),
        public_key,
        groups: vec!["lease-group".to_owned()],
        allow_relay: false,
        allowed_proxy_cidrs: vec!["10.20.0.0/24".to_owned()],
        expiry_unix,
        reusable: false,
    }
}

fn storage_with_snapshot(snapshot: Value) -> Arc<MemoryCredentialStorage> {
    Arc::new(MemoryCredentialStorage {
        serialized: Mutex::new(Some(serde_json::to_string(&snapshot).unwrap())),
    })
}

fn legacy_entry(
    pubkey: [u8; 32],
    secret: Option<&str>,
    expiration: i64,
    reusable: Option<bool>,
) -> Value {
    let mut entry = json!({
        "pubkey": pubkey_b64(&pubkey),
        "groups": ["legacy"],
        "allow_relay": true,
        "allowed_proxy_cidrs": ["10.0.0.0/24"],
        "expiry_unix": expiration,
        "created_at_unix": expiration.saturating_sub(600),
    });
    if let Some(secret) = secret {
        entry["secret"] = json!(secret);
    }
    if let Some(reusable) = reusable {
        entry["reusable"] = json!(reusable);
    }
    entry
}

#[test]
fn legacy_flat_credential_file_with_secret_infers_local_generated() {
    let expiry_unix = now_unix() + 3600;
    let pubkey = pubkey_of(11);
    let secret = secret_b64(11);
    let storage = storage_with_snapshot(json!({
        "legacy-local": legacy_entry(pubkey, Some(&secret), expiry_unix, None),
    }));

    let manager = CredentialManager::from_storage(storage);

    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 1);
    let info = &credentials[0];
    assert_eq!(info.credential_id, "legacy-local");
    assert_eq!(info.source, CredentialSource::LocalGenerated);
    assert_eq!(info.groups, ["legacy"]);
    assert!(info.allow_relay);
    assert_eq!(info.allowed_proxy_cidrs, ["10.0.0.0/24"]);
    assert_eq!(info.expiry_unix, expiry_unix);
    // Legacy flat entries omit `reusable`; the compatibility default is `true`.
    assert_eq!(info.reusable, Some(true));
    assert_eq!(info.public_key_fingerprint.len(), 64);
    assert!(manager.is_pubkey_trusted(&pubkey));

    let reused = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: vec!["other".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(7200),
            credential_id: Some("legacy-local".to_owned()),
            reusable: true,
        })
        .unwrap();
    assert_eq!(reused.credential_id, "legacy-local");
    assert_eq!(reused.secret, secret);
    assert!(!reused.changed);
    assert_eq!(manager.list_credentials(), credentials);
}

#[test]
fn legacy_flat_credential_file_empty_or_missing_secret_infers_dynamic_pubkey_lease() {
    let expiry_unix = now_unix() + 3600;
    let empty_secret_pubkey = pubkey_of(12);
    let missing_secret_pubkey = pubkey_of(13);
    let null_secret_pubkey = pubkey_of(14);
    let storage = storage_with_snapshot(json!({
        "legacy-empty-secret": legacy_entry(empty_secret_pubkey, Some(""), expiry_unix, Some(false)),
        "legacy-missing-secret": legacy_entry(missing_secret_pubkey, None, expiry_unix, Some(false)),
        "legacy-null-secret": legacy_entry(null_secret_pubkey, None, expiry_unix, Some(false)),
    }));
    let before = storage.serialized.lock().unwrap().clone().unwrap();

    let manager = CredentialManager::from_storage(storage.clone());

    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 3);
    for (info, (id, pubkey)) in credentials.iter().zip([
        ("legacy-empty-secret", empty_secret_pubkey),
        ("legacy-missing-secret", missing_secret_pubkey),
        ("legacy-null-secret", null_secret_pubkey),
    ]) {
        assert_eq!(info.credential_id, id);
        assert_eq!(info.source, CredentialSource::DynamicPubkeyLease);
        assert_eq!(info.reusable, Some(false));
        assert!(manager.is_pubkey_trusted(&pubkey));
    }

    for id in [
        "legacy-empty-secret",
        "legacy-missing-secret",
        "legacy-null-secret",
    ] {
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
    }
    assert_eq!(manager.list_credentials(), credentials);
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        Some(before.as_str())
    );
}

#[test]
fn explicit_source_field_is_honored() {
    let expiry_unix = now_unix() + 3600;
    let local_pubkey = pubkey_of(15);
    let local_secret = secret_b64(15);
    let dynamic_pubkey = pubkey_of(16);

    let mut local_entry = legacy_entry(local_pubkey, Some(&local_secret), expiry_unix, Some(true));
    local_entry["source"] = json!("local_generated");
    let mut dynamic_entry = legacy_entry(dynamic_pubkey, None, expiry_unix, Some(false));
    dynamic_entry["source"] = json!("dynamic_pubkey_lease");

    let storage = storage_with_snapshot(json!({
        "explicit-local": local_entry,
        "explicit-dynamic": dynamic_entry,
    }));
    let manager = CredentialManager::from_storage(storage);

    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 2);
    let local = credentials
        .iter()
        .find(|info| info.credential_id == "explicit-local")
        .unwrap();
    let dynamic = credentials
        .iter()
        .find(|info| info.credential_id == "explicit-dynamic")
        .unwrap();
    assert_eq!(local.source, CredentialSource::LocalGenerated);
    assert_eq!(dynamic.source, CredentialSource::DynamicPubkeyLease);
    assert!(manager.is_pubkey_trusted(&local_pubkey));
    assert!(manager.is_pubkey_trusted(&dynamic_pubkey));

    let reused = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(60),
            credential_id: Some("explicit-local".to_owned()),
            reusable: true,
        })
        .unwrap();
    assert_eq!(reused.secret, local_secret);
    assert!(!reused.changed);

    let error = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(60),
            credential_id: Some("explicit-dynamic".to_owned()),
            reusable: true,
        })
        .unwrap_err();
    assert_eq!(
        error,
        "credential_id explicit-dynamic is a pubkey-only credential and has no stored secret"
    );
}

#[test]
fn credential_file_rejects_invalid_entries_fail_closed() {
    let expiry_unix = now_unix() + 3600;
    let valid_pubkey = pubkey_of(17);
    let secret = secret_b64(17);

    let cases = [
        (
            "managed-source-in-file",
            json!({
                "pubkey": pubkey_b64(&valid_pubkey),
                "secret": secret,
                "groups": ["legacy"],
                "allow_relay": false,
                "allowed_proxy_cidrs": [],
                "expiry_unix": expiry_unix,
                "created_at_unix": expiry_unix - 60,
                "source": "config_managed",
            }),
        ),
        (
            "dynamic-source-with-secret",
            json!({
                "pubkey": pubkey_b64(&valid_pubkey),
                "secret": secret,
                "groups": ["legacy"],
                "allow_relay": false,
                "allowed_proxy_cidrs": [],
                "expiry_unix": expiry_unix,
                "created_at_unix": expiry_unix - 60,
                "source": "dynamic_pubkey_lease",
            }),
        ),
        (
            "zero-pubkey",
            json!({
                "pubkey": pubkey_b64(&[0u8; 32]),
                "groups": ["legacy"],
                "allow_relay": false,
                "allowed_proxy_cidrs": [],
                "expiry_unix": expiry_unix,
                "created_at_unix": expiry_unix - 60,
            }),
        ),
        (
            "short-pubkey",
            json!({
                "pubkey": BASE64_STANDARD.encode([1u8; 16]),
                "groups": ["legacy"],
                "allow_relay": false,
                "allowed_proxy_cidrs": [],
                "expiry_unix": expiry_unix,
                "created_at_unix": expiry_unix - 60,
            }),
        ),
    ];

    for (credential_id, entry) in cases {
        let storage = storage_with_snapshot(json!({ credential_id: entry }));
        let manager = CredentialManager::from_storage(storage);

        assert!(
            manager.list_credentials().is_empty(),
            "invalid credential_file entry {credential_id} must fail closed"
        );
        assert!(!manager.is_pubkey_trusted(&valid_pubkey));
        let error = manager
            .generate_credential_with_options(CredentialCreateOptions {
                groups: Vec::new(),
                allow_relay: false,
                allowed_proxy_cidrs: Vec::new(),
                ttl: Duration::from_secs(60),
                credential_id: None,
                reusable: true,
            })
            .unwrap_err();
        assert!(
            error.contains("credential storage is unavailable"),
            "{credential_id}: {error}"
        );
    }
}

#[test]
fn managed_credentials_hot_reload_preserves_base_dynamic_and_local_entries() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let expiry_unix = now_unix() + 3600;

    let local = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: vec!["local".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(3600),
            credential_id: Some("local-id".to_owned()),
            reusable: true,
        })
        .unwrap();
    let local_pubkey = pubkey_from_secret_b64(&local.secret);
    assert_eq!(local.credential_id, "local-id");

    let lease_pubkey = pubkey_of(22);
    assert!(
        manager
            .register_pubkey_credential(register_options("lease-id", lease_pubkey, expiry_unix))
            .unwrap()
    );

    manager
        .install_initial_managed_credentials(&[managed_credential("managed-a", 23, expiry_unix)])
        .unwrap();
    let base_snapshot = storage.serialized.lock().unwrap().clone().unwrap();
    let base_snapshot_json: Value = serde_json::from_str(&base_snapshot).unwrap();
    let stored_ids = base_snapshot_json
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(stored_ids.len(), 2);
    assert!(stored_ids.contains(&"local-id".to_owned()));
    assert!(stored_ids.contains(&"lease-id".to_owned()));
    assert!(!stored_ids.contains(&"managed-a".to_owned()));

    let assert_base_preserved = |manager: &CredentialManager| {
        let credentials = manager.list_credentials();
        let local = credentials
            .iter()
            .find(|info| info.credential_id == "local-id")
            .expect("LocalGenerated entry must survive managed reload");
        assert_eq!(local.source, CredentialSource::LocalGenerated);
        let lease = credentials
            .iter()
            .find(|info| info.credential_id == "lease-id")
            .expect("DynamicPubkeyLease entry must survive managed reload");
        assert_eq!(lease.source, CredentialSource::DynamicPubkeyLease);
        assert!(manager.is_pubkey_trusted(&local_pubkey));
        assert!(manager.is_pubkey_trusted(&lease_pubkey));
    };
    assert_base_preserved(&manager);

    // Conflicts against base entries are rejected before touching managed state.
    let id_conflict = manager
        .install_initial_managed_credentials(&[managed_credential("local-id", 24, expiry_unix)])
        .unwrap_err();
    assert!(
        id_conflict.contains("already owned by the credential file"),
        "{id_conflict}"
    );
    let pubkey_conflict = manager
        .install_initial_managed_credentials(&[managed_credential(
            "managed-conflict",
            22,
            expiry_unix,
        )])
        .unwrap_err();
    assert_eq!(
        pubkey_conflict,
        "credential public key is already registered"
    );
    assert!(
        manager
            .list_credentials()
            .iter()
            .any(|info| info.credential_id == "managed-a")
    );

    // Hot-reload replaces only ConfigManaged entries.
    manager
        .install_initial_managed_credentials(&[managed_credential("managed-b", 25, expiry_unix)])
        .unwrap();
    {
        let credentials = manager.list_credentials();
        assert_eq!(credentials.len(), 3);
        assert!(
            !credentials
                .iter()
                .any(|info| info.credential_id == "managed-a")
        );
        let managed = credentials
            .iter()
            .find(|info| info.credential_id == "managed-b")
            .unwrap();
        assert_eq!(managed.source, CredentialSource::ConfigManaged);
        assert!(!manager.is_pubkey_trusted(&pubkey_of(23)));
        assert!(manager.is_pubkey_trusted(&pubkey_of(25)));
    }
    assert_base_preserved(&manager);

    // Clearing managed credentials also leaves base entries untouched.
    manager.install_initial_managed_credentials(&[]).unwrap();
    {
        let credentials = manager.list_credentials();
        assert_eq!(credentials.len(), 2);
        assert!(
            !credentials
                .iter()
                .any(|info| info.source == CredentialSource::ConfigManaged)
        );
        assert!(!manager.is_pubkey_trusted(&pubkey_of(25)));
    }
    assert_base_preserved(&manager);
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        Some(base_snapshot.as_str())
    );

    let reloaded = CredentialManager::from_storage(storage);
    let reloaded_credentials = reloaded.list_credentials();
    assert_eq!(reloaded_credentials.len(), 2);
    assert!(
        reloaded_credentials
            .iter()
            .all(|info| { info.credential_id == "local-id" || info.credential_id == "lease-id" })
    );
}

#[test]
fn register_pubkey_credential_rejects_invalid_inputs_without_mutation() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let expiry_unix = now_unix() + 3600;
    let base_pubkey = pubkey_of(31);
    assert!(
        manager
            .register_pubkey_credential(register_options("valid-base", base_pubkey, expiry_unix))
            .unwrap()
    );
    let before_storage = storage.serialized.lock().unwrap().clone();
    let before_credentials = manager.list_credentials();
    let now = now_unix();

    let invalid_cases = [
        ("empty-id", register_options("", pubkey_of(32), expiry_unix)),
        (
            "whitespace-id",
            register_options("   ", pubkey_of(32), expiry_unix),
        ),
        (
            "zero-pubkey",
            register_options("zero-pubkey", [0u8; 32], expiry_unix),
        ),
        (
            "expired",
            register_options("expired", pubkey_of(32), now - 1),
        ),
        (
            "expiry-now",
            register_options("expiry-now", pubkey_of(32), now),
        ),
        (
            "expiry-zero",
            register_options("expiry-zero", pubkey_of(32), 0),
        ),
        (
            "expiry-infinite",
            register_options("expiry-infinite", pubkey_of(32), i64::MAX),
        ),
        (
            "invalid-cidr",
            CredentialPubkeyRegisterOptions {
                allowed_proxy_cidrs: vec!["not-a-cidr".to_owned()],
                ..register_options("invalid-cidr", pubkey_of(32), expiry_unix)
            },
        ),
    ];

    for (case, options) in invalid_cases {
        let error = manager
            .register_pubkey_credential(options)
            .expect_err(&format!("{case} must be rejected"));
        assert!(!error.is_empty(), "{case} must return a semantic error");
        assert_eq!(manager.list_credentials(), before_credentials, "{case}");
        assert_eq!(
            storage.serialized.lock().unwrap().as_deref(),
            before_storage.as_deref(),
            "{case} must not persist"
        );
    }

    let valid = register_options("finite-expiry", pubkey_of(33), expiry_unix);
    assert!(manager.register_pubkey_credential(valid).unwrap());
    assert_eq!(manager.list_credentials().len(), 2);
}

#[test]
fn register_pubkey_credential_rejects_id_and_pubkey_conflicts() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage);
    let expiry_unix = now_unix() + 3600;

    manager
        .install_initial_managed_credentials(&[managed_credential("managed-id", 41, expiry_unix)])
        .unwrap();
    manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: vec!["local".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(3600),
            credential_id: Some("local-id".to_owned()),
            reusable: true,
        })
        .unwrap();

    // ConfigManaged credential_id conflict.
    let managed_error = manager
        .register_pubkey_credential(register_options("managed-id", pubkey_of(42), expiry_unix))
        .unwrap_err();
    assert_eq!(
        managed_error,
        "credential_id managed-id is managed by configuration"
    );

    // LocalGenerated credential_id conflict.
    let local_error = manager
        .register_pubkey_credential(register_options("local-id", pubkey_of(43), expiry_unix))
        .unwrap_err();
    assert_eq!(
        local_error,
        "credential_id local-id is owned by a secret-backed credential"
    );

    // Ephemeral credential_id conflict.
    let ephemeral_uuid = manager
        .register_ephemeral_credential(pubkey_of(44), vec!["ephemeral".to_owned()])
        .unwrap();
    let ephemeral_error = manager
        .register_pubkey_credential(register_options(
            &ephemeral_uuid.to_string(),
            pubkey_of(45),
            expiry_unix,
        ))
        .unwrap_err();
    assert_eq!(
        ephemeral_error,
        format!("credential_id {ephemeral_uuid} is already used by an ephemeral credential")
    );

    // First dynamic lease is accepted.
    let lease_pubkey = pubkey_of(46);
    assert!(
        manager
            .register_pubkey_credential(register_options("lease-one", lease_pubkey, expiry_unix))
            .unwrap()
    );

    // Duplicate active pubkey across different dynamic lease IDs.
    let duplicate_lease_error = manager
        .register_pubkey_credential(register_options("lease-two", lease_pubkey, expiry_unix))
        .unwrap_err();
    assert_eq!(
        duplicate_lease_error,
        "credential public key is already bound to another active credential_id"
    );

    // Duplicate pubkey against an active ConfigManaged credential.
    let managed_pubkey_error = manager
        .register_pubkey_credential(register_options(
            "lease-vs-managed",
            pubkey_of(41),
            expiry_unix,
        ))
        .unwrap_err();
    assert_eq!(
        managed_pubkey_error,
        "credential public key is already bound to another active credential_id"
    );

    // Duplicate pubkey against an active ephemeral credential.
    let ephemeral_pubkey_error = manager
        .register_pubkey_credential(register_options(
            "lease-vs-ephemeral",
            pubkey_of(44),
            expiry_unix,
        ))
        .unwrap_err();
    assert_eq!(
        ephemeral_pubkey_error,
        "credential public key is already bound to another active credential_id"
    );

    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 3);
    assert!(
        credentials
            .iter()
            .any(|info| info.credential_id == "managed-id")
    );
    assert!(
        credentials
            .iter()
            .any(|info| info.credential_id == "local-id")
    );
    let lease = credentials
        .iter()
        .find(|info| info.credential_id == "lease-one")
        .unwrap();
    assert_eq!(lease.source, CredentialSource::DynamicPubkeyLease);
    assert!(manager.is_pubkey_trusted(&pubkey_of(41)));
    assert!(manager.is_pubkey_trusted(&pubkey_of(44)));
    assert!(manager.is_pubkey_trusted(&lease_pubkey));
    assert!(!manager.is_pubkey_trusted(&pubkey_of(42)));
    assert!(!manager.is_pubkey_trusted(&pubkey_of(43)));
    assert!(!manager.is_pubkey_trusted(&pubkey_of(45)));
}

#[test]
fn register_pubkey_credential_identical_update_is_noop_and_persists_flat_json() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let expiry_unix = now_unix() + 3600;
    let pubkey = pubkey_of(51);
    let options = register_options("lease-id", pubkey, expiry_unix);

    assert!(manager.register_pubkey_credential(options.clone()).unwrap());
    let first_serialized = storage.serialized.lock().unwrap().clone().unwrap();
    let first_snapshot: Value = serde_json::from_str(&first_serialized).unwrap();
    let first_entry = first_snapshot["lease-id"].clone();
    let created_at_unix = first_entry["created_at_unix"].clone();
    assert!(created_at_unix.is_number());
    assert_flat_pubkey_lease_entry(&first_entry, &pubkey, expiry_unix);

    assert!(!manager.register_pubkey_credential(options.clone()).unwrap());
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        Some(first_serialized.as_str())
    );

    let changed = CredentialPubkeyRegisterOptions {
        groups: vec!["renewed".to_owned()],
        expiry_unix: expiry_unix + 600,
        ..options.clone()
    };
    assert!(manager.register_pubkey_credential(changed.clone()).unwrap());
    let second_serialized = storage.serialized.lock().unwrap().clone().unwrap();
    assert_ne!(second_serialized, first_serialized);
    let second_snapshot: Value = serde_json::from_str(&second_serialized).unwrap();
    let second_entry = &second_snapshot["lease-id"];
    assert_eq!(second_entry["groups"], json!(["renewed"]));
    assert_eq!(second_entry["expiry_unix"], json!(expiry_unix + 600));
    assert_eq!(second_entry["created_at_unix"], created_at_unix);
    assert!(second_entry.get("secret").is_none());
    assert!(second_entry.get("grant").is_none());
    assert_eq!(second_entry["pubkey"], json!(pubkey_b64(&pubkey)));
    assert_eq!(second_entry["source"], json!("dynamic_pubkey_lease"));

    assert!(!manager.register_pubkey_credential(changed).unwrap());

    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 1);
    let info = &credentials[0];
    assert_eq!(info.credential_id, "lease-id");
    assert_eq!(info.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(info.groups, ["renewed"]);
    assert_eq!(info.expiry_unix, expiry_unix + 600);
    assert_eq!(info.reusable, Some(false));
    assert_eq!(info.allowed_proxy_cidrs, ["10.20.0.0/24"]);
    assert!(!info.allow_relay);

    let reloaded = CredentialManager::from_storage(storage);
    assert_eq!(reloaded.list_credentials(), credentials);
    assert!(reloaded.is_pubkey_trusted(&pubkey));
}

fn assert_flat_pubkey_lease_entry(entry: &Value, pubkey: &[u8; 32], expiry_unix: i64) {
    assert!(entry.get("secret").is_none());
    assert!(entry.get("grant").is_none());
    assert_eq!(entry["pubkey"], json!(pubkey_b64(pubkey)));
    assert_eq!(entry["groups"], json!(["lease-group"]));
    assert_eq!(entry["allow_relay"], json!(false));
    assert_eq!(entry["allowed_proxy_cidrs"], json!(["10.20.0.0/24"]));
    assert_eq!(entry["reusable"], json!(false));
    assert_eq!(entry["expiry_unix"], json!(expiry_unix));
    assert_eq!(entry["source"], json!("dynamic_pubkey_lease"));
}

#[test]
fn generate_credential_errors_on_pubkey_only_entry_without_overwrite() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let expiry_unix = now_unix() + 3600;
    let pubkey = pubkey_of(61);
    assert!(
        manager
            .register_pubkey_credential(register_options("pubkey-only", pubkey, expiry_unix))
            .unwrap()
    );
    let before_storage = storage.serialized.lock().unwrap().clone().unwrap();
    let before_credentials = manager.list_credentials();

    let error = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: vec!["admins".to_owned()],
            allow_relay: true,
            allowed_proxy_cidrs: vec!["10.0.0.0/8".to_owned()],
            ttl: Duration::from_secs(7200),
            credential_id: Some("pubkey-only".to_owned()),
            reusable: true,
        })
        .unwrap_err();

    assert_eq!(
        error,
        "credential_id pubkey-only is a pubkey-only credential and has no stored secret"
    );
    assert_eq!(manager.list_credentials(), before_credentials);
    let info = &before_credentials[0];
    assert_eq!(info.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(info.groups, ["lease-group"]);
    assert_eq!(info.expiry_unix, expiry_unix);
    assert!(manager.is_pubkey_trusted(&pubkey));
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        Some(before_storage.as_str())
    );
}

#[test]
fn get_trusted_pubkeys_are_sorted_deterministically() {
    let populate = |reversed: bool| -> Vec<Vec<u8>> {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage);
        let expiry_unix = now_unix() + 3600;

        let local_seeds = if reversed { [2u8, 1u8] } else { [1u8, 2u8] };
        for (index, seed) in local_seeds.into_iter().enumerate() {
            manager
                .upsert_credential(CredentialUpsertOptions {
                    credential_id: format!("local-{seed}-{index}"),
                    credential_secret: secret_b64(seed),
                    groups: vec!["local".to_owned()],
                    allow_relay: false,
                    allowed_proxy_cidrs: Vec::new(),
                    expiry_unix,
                    reusable: true,
                })
                .unwrap();
        }

        let lease_seeds = if reversed { [4u8, 3u8] } else { [3u8, 4u8] };
        for (index, seed) in lease_seeds.into_iter().enumerate() {
            manager
                .register_pubkey_credential(register_options(
                    &format!("lease-{seed}-{index}"),
                    pubkey_of(seed),
                    expiry_unix,
                ))
                .unwrap();
        }

        let managed = if reversed {
            vec![
                managed_credential("managed-b", 6, expiry_unix),
                managed_credential("managed-a", 5, expiry_unix),
            ]
        } else {
            vec![
                managed_credential("managed-a", 5, expiry_unix),
                managed_credential("managed-b", 6, expiry_unix),
            ]
        };
        manager
            .install_initial_managed_credentials(&managed)
            .unwrap();

        let ephemeral_seeds = if reversed { [8u8, 7u8] } else { [7u8, 8u8] };
        for seed in ephemeral_seeds {
            manager
                .register_ephemeral_credential(pubkey_of(seed), vec!["ephemeral".to_owned()])
                .unwrap();
        }

        manager
            .get_trusted_pubkeys("network-secret")
            .into_iter()
            .map(|proof| {
                proof
                    .credential
                    .expect("trusted pubkey proof must include credential")
                    .pubkey
            })
            .collect()
    };

    let forward = populate(false);
    let reversed = populate(true);
    let mut expected = (1u8..=8u8)
        .map(|seed| pubkey_of(seed).to_vec())
        .collect::<Vec<_>>();
    expected.sort();

    assert_eq!(forward.len(), 8);
    assert_eq!(forward, expected);
    assert_eq!(reversed, expected);
    assert!(forward.windows(2).all(|window| window[0] < window[1]));
}

#[test]
fn register_and_renew_accept_far_future_safe_timestamp_253402300799() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage);
    let far_future_expiry: i64 = 253_402_300_799;
    let pubkey = pubkey_of(71);

    assert!(
        manager
            .register_pubkey_credential(register_options(
                "resident-lease",
                pubkey,
                far_future_expiry,
            ))
            .unwrap()
    );
    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].credential_id, "resident-lease");
    assert_eq!(credentials[0].source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(credentials[0].expiry_unix, far_future_expiry);
    assert!(manager.is_pubkey_trusted(&pubkey));

    // Renewal may keep using the same far-future safe timestamp.
    assert!(
        manager
            .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                groups: vec!["resident-group".to_owned()],
                allow_relay: None,
                allowed_proxy_cidrs: None,
                expiry_unix: far_future_expiry,
                reusable: None,
                ..renew_options("resident-lease", pubkey, far_future_expiry)
            })
            .unwrap()
    );
    let renewed = manager.list_credentials();
    assert_eq!(renewed[0].expiry_unix, far_future_expiry);
    assert_eq!(renewed[0].groups, ["resident-group"]);
}

#[cfg(feature = "web-client")]
#[test]
fn register_and_renew_reject_pending_managed_id_and_pubkey_conflicts() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let expiry_unix = now_unix() + 3600;

    // Reserve a pending managed replacement without installing it.
    let replacement = manager
        .validate_managed_credentials(&[managed_credential("pending-id", 72, expiry_unix)])
        .unwrap();

    let pending_id_error = manager
        .register_pubkey_credential(register_options("pending-id", pubkey_of(73), expiry_unix))
        .unwrap_err();
    assert_eq!(
        pending_id_error,
        "credential_id pending-id is managed by configuration"
    );

    let pending_pubkey_error = manager
        .register_pubkey_credential(register_options(
            "lease-vs-pending",
            pubkey_of(72),
            expiry_unix,
        ))
        .unwrap_err();
    assert_eq!(
        pending_pubkey_error,
        "credential public key is already bound to another active credential_id"
    );

    let pending_renew_error = manager
        .renew_pubkey_credential(renew_options("pending-id", pubkey_of(72), expiry_unix))
        .unwrap_err();
    assert_eq!(
        pending_renew_error,
        "credential_id pending-id is managed by configuration and cannot be renewed"
    );

    // A non-conflicting lease is still admitted while the replacement is pending.
    assert!(
        manager
            .register_pubkey_credential(register_options(
                "independent-lease",
                pubkey_of(74),
                expiry_unix,
            ))
            .unwrap()
    );
    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].credential_id, "independent-lease");
    assert!(!manager.is_pubkey_trusted(&pubkey_of(72)));
    assert!(!manager.is_pubkey_trusted(&pubkey_of(73)));
    assert!(manager.is_pubkey_trusted(&pubkey_of(74)));

    drop(replacement);
}

#[test]
fn renew_pubkey_credential_updates_active_dynamic_lease_in_place() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let now = now_unix();
    let initial_expiry = now + 600;
    let renewed_expiry = now + 7200;
    let pubkey = pubkey_of(81);
    let lease_options = register_options("lease-renew", pubkey, initial_expiry);
    assert!(manager.register_pubkey_credential(lease_options).unwrap());

    let first_snapshot: Value =
        serde_json::from_str(&storage.serialized.lock().unwrap().clone().unwrap()).unwrap();
    let created_at_unix = first_snapshot["lease-renew"]["created_at_unix"].clone();

    let options = renew_options("lease-renew", pubkey, renewed_expiry);
    assert!(manager.renew_pubkey_credential(options.clone()).unwrap());
    let renewed_snapshot: Value =
        serde_json::from_str(&storage.serialized.lock().unwrap().clone().unwrap()).unwrap();
    let renewed_entry = &renewed_snapshot["lease-renew"];
    assert_eq!(renewed_entry["expiry_unix"], json!(renewed_expiry));
    assert_eq!(renewed_entry["groups"], json!(["renewed"]));
    assert_eq!(renewed_entry["allow_relay"], json!(true));
    assert_eq!(
        renewed_entry["allowed_proxy_cidrs"],
        json!(["10.30.0.0/24"])
    );
    assert_eq!(renewed_entry["reusable"], json!(true));
    assert_eq!(renewed_entry["source"], json!("dynamic_pubkey_lease"));
    assert!(renewed_entry.get("secret").is_none());
    assert_eq!(renewed_entry["created_at_unix"], created_at_unix);

    let credentials = manager.list_credentials();
    assert_eq!(credentials.len(), 1);
    let info = &credentials[0];
    assert_eq!(info.credential_id, "lease-renew");
    assert_eq!(info.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(info.groups, ["renewed"]);
    assert!(info.allow_relay);
    assert_eq!(info.allowed_proxy_cidrs, ["10.30.0.0/24"]);
    assert_eq!(info.reusable, Some(true));
    assert_eq!(info.expiry_unix, renewed_expiry);
    assert!(manager.is_pubkey_trusted(&pubkey));

    // Repeating the identical renewal is an idempotent no-op without persistence.
    let serialized_before_noop = storage.serialized.lock().unwrap().clone().unwrap();
    assert!(!manager.renew_pubkey_credential(options).unwrap());
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        Some(serialized_before_noop.as_str())
    );

    // Omitted optional grant fields preserve existing values.
    assert!(
        manager
            .renew_pubkey_credential(CredentialPubkeyRenewOptions {
                groups: vec!["renewed-again".to_owned()],
                allow_relay: None,
                allowed_proxy_cidrs: None,
                expiry_unix: renewed_expiry + 600,
                reusable: None,
                ..renew_options("lease-renew", pubkey, renewed_expiry + 600)
            })
            .unwrap()
    );
    let preserved = manager.list_credentials();
    assert_eq!(preserved[0].expiry_unix, renewed_expiry + 600);
    assert_eq!(preserved[0].groups, ["renewed-again"]);
    assert!(preserved[0].allow_relay);
    assert_eq!(preserved[0].allowed_proxy_cidrs, ["10.30.0.0/24"]);
    assert_eq!(preserved[0].reusable, Some(true));
}

#[test]
fn renew_pubkey_credential_is_strict_renew_only_and_never_resurrects() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let now = now_unix();
    let expiry_unix = now + 3600;

    // Missing credential_id must not be registered implicitly.
    let storage_before = storage.serialized.lock().unwrap().clone();
    let missing_error = manager
        .renew_pubkey_credential(renew_options("missing-lease", pubkey_of(82), expiry_unix))
        .unwrap_err();
    assert_eq!(
        missing_error,
        "credential_id missing-lease does not exist or has been revoked and cannot be renewed"
    );
    assert!(manager.list_credentials().is_empty());
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        storage_before.as_deref()
    );

    // Revoked DynamicPubkeyLease must not be resurrected.
    let revoked_pubkey = pubkey_of(83);
    assert!(
        manager
            .register_pubkey_credential(register_options(
                "revoked-lease",
                revoked_pubkey,
                expiry_unix,
            ))
            .unwrap()
    );
    assert!(manager.revoke_credential("revoked-lease").unwrap());
    let storage_after_revoke = storage.serialized.lock().unwrap().clone();
    let revoked_error = manager
        .renew_pubkey_credential(renew_options(
            "revoked-lease",
            revoked_pubkey,
            expiry_unix + 600,
        ))
        .unwrap_err();
    assert_eq!(
        revoked_error,
        "credential_id revoked-lease does not exist or has been revoked and cannot be renewed"
    );
    assert!(!manager.is_pubkey_trusted(&revoked_pubkey));
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        storage_after_revoke.as_deref()
    );

    // Mismatched public_key is rejected without mutating the active lease.
    let mismatched_pubkey = pubkey_of(84);
    assert!(
        manager
            .register_pubkey_credential(register_options(
                "mismatch-lease",
                mismatched_pubkey,
                expiry_unix,
            ))
            .unwrap()
    );
    let storage_before_mismatch = storage.serialized.lock().unwrap().clone();
    let mismatch_error = manager
        .renew_pubkey_credential(renew_options(
            "mismatch-lease",
            pubkey_of(85),
            expiry_unix + 600,
        ))
        .unwrap_err();
    assert_eq!(
        mismatch_error,
        "credential_id mismatch-lease public_key does not match the active lease"
    );
    let lease_info = manager
        .list_credentials()
        .into_iter()
        .find(|info| info.credential_id == "mismatch-lease")
        .unwrap();
    assert_eq!(lease_info.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(lease_info.expiry_unix, expiry_unix);
    assert!(manager.is_pubkey_trusted(&mismatched_pubkey));
    assert!(!manager.is_pubkey_trusted(&pubkey_of(85)));
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        storage_before_mismatch.as_deref()
    );

    // Renewal expiry constraints: <= now and i64::MAX are rejected.
    for invalid_expiry in [now, now - 1, 0, i64::MAX] {
        let expiry_error = manager
            .renew_pubkey_credential(renew_options(
                "mismatch-lease",
                mismatched_pubkey,
                invalid_expiry,
            ))
            .unwrap_err();
        assert!(!expiry_error.is_empty());
    }
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        storage_before_mismatch.as_deref()
    );

    // ConfigManaged credentials cannot be renewed.
    manager
        .install_initial_managed_credentials(&[managed_credential(
            "managed-lease",
            86,
            expiry_unix,
        )])
        .unwrap();
    let storage_before_managed_renew = storage.serialized.lock().unwrap().clone();
    let managed_error = manager
        .renew_pubkey_credential(renew_options(
            "managed-lease",
            pubkey_of(86),
            expiry_unix + 600,
        ))
        .unwrap_err();
    assert_eq!(
        managed_error,
        "credential_id managed-lease is managed by configuration and cannot be renewed"
    );
    assert!(manager.is_pubkey_trusted(&pubkey_of(86)));
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        storage_before_managed_renew.as_deref()
    );

    // LocalGenerated credentials cannot be renewed into a pubkey lease.
    let local = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: vec!["local".to_owned()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(3600),
            credential_id: Some("local-lease".to_owned()),
            reusable: true,
        })
        .unwrap();
    let local_pubkey = pubkey_from_secret_b64(&local.secret);
    let storage_before_local_renew = storage.serialized.lock().unwrap().clone();
    let local_error = manager
        .renew_pubkey_credential(renew_options(
            "local-lease",
            local_pubkey,
            expiry_unix + 600,
        ))
        .unwrap_err();
    assert_eq!(
        local_error,
        "credential_id local-lease is owned by a secret-backed credential and cannot be renewed"
    );
    let local_info = manager
        .list_credentials()
        .into_iter()
        .find(|info| info.credential_id == "local-lease")
        .unwrap();
    assert_eq!(local_info.source, CredentialSource::LocalGenerated);
    assert_eq!(
        storage.serialized.lock().unwrap().as_deref(),
        storage_before_local_renew.as_deref()
    );

    // Ephemeral credentials cannot be renewed.
    let ephemeral_uuid = manager
        .register_ephemeral_credential(pubkey_of(87), vec!["ephemeral".to_owned()])
        .unwrap();
    let ephemeral_error = manager
        .renew_pubkey_credential(renew_options(
            &ephemeral_uuid.to_string(),
            pubkey_of(87),
            expiry_unix + 600,
        ))
        .unwrap_err();
    assert_eq!(
        ephemeral_error,
        format!("credential_id {ephemeral_uuid} is an ephemeral credential and cannot be renewed")
    );
    assert!(manager.is_pubkey_trusted(&pubkey_of(87)));

    // An already-expired lease loaded from credential_file cannot be renewed.
    let expired_pubkey = pubkey_of(88);
    let expired_storage = storage_with_snapshot(json!({
        "expired-lease": legacy_entry(expired_pubkey, None, now - 10, Some(false)),
    }));
    let expired_before = expired_storage.serialized.lock().unwrap().clone();
    let expired_manager = CredentialManager::from_storage(expired_storage.clone());
    let expired_error = expired_manager
        .renew_pubkey_credential(renew_options(
            "expired-lease",
            expired_pubkey,
            expiry_unix + 600,
        ))
        .unwrap_err();
    assert_eq!(
        expired_error,
        "credential_id expired-lease has expired and cannot be renewed"
    );
    assert!(!expired_manager.is_pubkey_trusted(&expired_pubkey));
    assert_eq!(
        expired_storage.serialized.lock().unwrap().as_deref(),
        expired_before.as_deref()
    );
}
