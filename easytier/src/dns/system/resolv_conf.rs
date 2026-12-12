use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    os::fd::AsRawFd,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
    path::{Path, PathBuf},
    sync::Mutex,
};

use easytier_core::config::dns::DNS_DEFAULT_SERVER_IP;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::system_conf::parse_resolv_conf;
use serde::{Deserialize, Serialize};

use super::{OSConfig, SystemConfig};

pub(crate) const SYSTEM_RESOLV_CONF: &str = "/etc/resolv.conf";

const HEADER: &str =
    "# Configured by EasyTier Magic DNS; all queries use its upstream forwarder.\n";
const OWNER_PREFIX: &str = "# EasyTier DNS ownership: ";
/// Records the Magic DNS addresses written to a managed file. The addresses
/// are configurable, so ownership cannot be inferred from a fixed address.
/// Files written without this line used the default address.
const SERVERS_PREFIX: &str = "# EasyTier DNS servers: ";
const RECOVERY_DIRECTORY: &str = ".easytier-dns";
const ORIGINAL_BACKUP: &str = "original.conf";
const RECOVERY_RECORD: &str = "recovery.json";

#[derive(Debug, thiserror::Error)]
#[error("resolv.conf was replaced outside EasyTier")]
struct ResolverReplaced {
    pub may_use_local_dns: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("automatic resolv.conf takeover requires a regular file, not a symlink")]
struct ResolverSymlink;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ResolverFile {
    content: String,
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}

impl ResolverFile {
    fn read(path: &Path) -> io::Result<Self> {
        Self::read_file(path, false)
    }

    fn read_for_replacement(path: &Path) -> io::Result<Self> {
        Self::read_file(path, true)
    }

    fn read_file(path: &Path, replacing: bool) -> io::Result<Self> {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(io::Error::other(ResolverSymlink));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::other(
                "Magic DNS requires a regular, unshared resolv.conf file",
            ));
        }
        if replacing {
            // Atomic replacement creates a new inode. Until attributes can be
            // preserved, refuse to discard SELinux labels, ACLs or other xattrs.
            // Ordinary upstream reads do not require changing this metadata.
            let size = unsafe { nix::libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
            if size > 0 {
                return Err(io::Error::other(format!(
                    "{} has extended attributes; preserving it instead of replacing system DNS",
                    path.display(),
                )));
            }
            if size < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(nix::libc::ENOTSUP) {
                    return Err(error);
                }
            }
        }
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        Ok(Self {
            content,
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
        })
    }

    fn same_owned_contents(&self, other: &Self) -> bool {
        self.device == other.device
            && self.inode == other.inode
            && self.uid == other.uid
            && self.gid == other.gid
            && self.content == other.content
    }

    fn is_managed(&self) -> bool {
        ResolvConfConfigurator::needs_recovery(&self.content)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRecord {
    target: PathBuf,
    original: ResolverFile,
    previous: ResolverFile,
    pending: ResolverFile,
    temporary: String,
}

struct RecoveryStore {
    directory: PathBuf,
    directory_file: File,
    parent_file: File,
    _lock: File,
}

impl RecoveryStore {
    fn backup_path(&self) -> PathBuf {
        self.directory.join(ORIGINAL_BACKUP)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)?;
        self.sync_directories()
    }

    fn sync_directories(&self) -> io::Result<()> {
        self.parent_file.sync_all()?;
        self.directory_file.sync_all()
    }

    fn trusted(metadata: &fs::Metadata, mode: u32) -> io::Result<()> {
        // The process must already have permission to change the resolver file.
        // Its recovery metadata must not be writable or replaceable by others.
        let uid = unsafe { nix::libc::geteuid() };
        if metadata.uid() != uid || metadata.mode() & 0o777 != mode {
            return Err(io::Error::other(
                "Untrusted EasyTier DNS recovery ownership or permissions",
            ));
        }
        Ok(())
    }

    fn open(parent: &Path) -> io::Result<Self> {
        let parent_file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
            .open(parent)?;
        let metadata = parent_file.metadata()?;
        let uid = unsafe { nix::libc::geteuid() };
        if metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "resolv.conf parent must be owned by EasyTier's user and not writable by others",
            ));
        }
        let directory = parent.join(RECOVERY_DIRECTORY);
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => parent_file.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let directory_file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
            .open(&directory)?;
        Self::trusted(&directory_file.metadata()?, 0o700)?;
        let lock_path = directory.join("lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&lock_path)?;
        let metadata = lock.metadata()?;
        Self::trusted(&metadata, 0o600)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::other("Invalid EasyTier DNS lock file"));
        }
        // Never delete this inode: all cooperating processes lock the same file,
        // including processes using different EasyTier instance/state dirs.
        if unsafe { nix::libc::flock(lock.as_raw_fd(), nix::libc::LOCK_EX | nix::libc::LOCK_NB) }
            != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "Another EasyTier process owns system DNS: {}",
                    io::Error::last_os_error(),
                ),
            ));
        }
        let current = fs::symlink_metadata(&lock_path)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(io::Error::other("EasyTier DNS lock was replaced"));
        }
        lock.sync_all()?;
        directory_file.sync_all()?;
        Ok(Self {
            directory,
            directory_file,
            parent_file,
            _lock: lock,
        })
    }

    fn read(&self, target: &Path) -> io::Result<Option<RecoveryRecord>> {
        Self::read_record(&self.directory, target)
    }

    /// Reads the durable record without the host lock. The record is replaced
    /// atomically, so a reader observes either the previous or the next record.
    fn read_record(directory: &Path, target: &Path) -> io::Result<Option<RecoveryRecord>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(directory.join(RECOVERY_RECORD))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        Self::trusted(&metadata, 0o600)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > 1024 * 1024 {
            return Err(io::Error::other("Invalid EasyTier DNS recovery record"));
        }
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        let record: RecoveryRecord = serde_json::from_str(&content).map_err(io::Error::other)?;
        if record.target != target
            || record
                .temporary
                .strip_prefix("resolver-")
                .is_none_or(|value| uuid::Uuid::parse_str(value).is_err())
            || [&record.original, &record.previous, &record.pending]
                .iter()
                .any(|file| file.mode & nix::libc::S_IFMT != nix::libc::S_IFREG)
            || (!record.previous.is_managed() && record.previous != record.original)
            || !record.pending.is_managed()
        {
            return Err(io::Error::other(
                "Inconsistent EasyTier DNS recovery record",
            ));
        }
        ResolvConfConfigurator::validate_original(&record.original.content)?;
        Ok(Some(record))
    }

    fn write(&self, record: &RecoveryRecord) -> io::Result<()> {
        let content = serde_json::to_vec(record).map_err(io::Error::other)?;
        if content.len() > 1024 * 1024 {
            return Err(io::Error::other(
                "EasyTier DNS recovery record is too large",
            ));
        }
        let temporary = self
            .directory
            .join(format!("record-{}", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.write_all(&content)?;
            file.sync_all()?;
            fs::rename(&temporary, self.directory.join(RECOVERY_RECORD))?;
            self.directory_file.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn remove(&self, record: &RecoveryRecord) -> io::Result<()> {
        for (path, expected) in [
            (self.directory.join(&record.temporary), &record.pending),
            (self.backup_path(), &record.original),
        ] {
            match ResolverFile::read(&path) {
                Ok(current) if current == *expected => fs::remove_file(path)?,
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "EasyTier DNS recovery file {} changed; preserving it",
                        path.display()
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        fs::remove_file(self.directory.join(RECOVERY_RECORD))?;
        self.directory_file.sync_all()
    }
}

#[derive(Default)]
struct ResolverState {
    original: Option<ResolverFile>,
    applied: Option<ResolverFile>,
    recovery: Option<RecoveryStore>,
    relinquished: Option<bool>,
}

impl ResolverState {
    fn relinquish(&mut self, replacement: &ResolverReplaced) {
        tracing::warn!(
            "resolv.conf was replaced outside EasyTier; leaving system DNS to the new writer"
        );
        *self = Self {
            relinquished: Some(replacement.may_use_local_dns),
            ..Self::default()
        };
    }
}

/// A plain resolv.conf cannot route domains. Route all DNS through the Magic
/// DNS addresses, whose root forwarder retains the original nameserver.
/// Managed files and local stubs need their own verified integration.
pub struct ResolvConfConfigurator {
    path: PathBuf,
    state: Mutex<ResolverState>,
}

impl ResolvConfConfigurator {
    pub(super) fn needs_recovery(content: &str) -> bool {
        content.starts_with(HEADER)
            && content.lines().nth(1).is_some_and(|line| {
                line.strip_prefix(OWNER_PREFIX)
                    .is_some_and(|value| uuid::Uuid::parse_str(value).is_ok())
            })
            && !resolv_conf::Config::parse(content.as_bytes())
                .is_ok_and(|config| has_only_nonlocal_upstreams(&config, &own_servers(content)))
    }

    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::new(ResolverState::default()),
        }
    }

    pub fn check_support(&self) -> io::Result<()> {
        let current = match ResolverFile::read(&self.path) {
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && Self::original_backup_exists(&self.path)? =>
            {
                // Leave recovery to the DNS server that wins the election.
                return Ok(());
            }
            current => current?,
        };
        if current.is_managed() {
            // Selection is read-only. Only the elected server may take the
            // host lock and inspect the durable recovery record.
            Ok(())
        } else {
            takeover_upstream(&current.content).map(|_| ())
        }
    }

    fn original_backup_exists(path: &Path) -> io::Result<bool> {
        path.with_file_name(RECOVERY_DIRECTORY)
            .join(ORIGINAL_BACKUP)
            .try_exists()
    }

    /// The resolver configuration system queries used before EasyTier took
    /// over `path`. Every process needs this upstream, including one that does
    /// not own system DNS, so it reads the durable record without the host lock.
    pub(crate) fn read_system_conf(path: &Path) -> io::Result<(ResolverConfig, ResolverOpts)> {
        // None while the file is taken over, including the moment between
        // moving the original away and installing the managed file.
        let read_unmanaged = || match fs::read_to_string(path) {
            Ok(content) if !Self::needs_recovery(&content) => Ok(Some(content)),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        };
        let content = match read_unmanaged()? {
            Some(content) => content,
            None => {
                match RecoveryStore::read_record(&path.with_file_name(RECOVERY_DIRECTORY), path)? {
                    Some(record) => record.original.content,
                    // The owner restored the original after the first read.
                    None => read_unmanaged()?.ok_or_else(|| {
                        io::Error::other("EasyTier DNS recovery record is missing")
                    })?,
                }
            }
        };
        parse_resolv_conf(content).map_err(io::Error::other)
    }

    /// Restores a takeover whose owner is gone, such as after a crash. A live
    /// owner restores its own takeover, so it is left alone.
    pub(crate) fn recover_orphaned(path: PathBuf) -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("resolv.conf has no parent directory"))?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.nlink() == 1 => {
                if !ResolverFile::read(&path)?.is_managed() {
                    return Ok(());
                }
            }
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // A crash after moving the original can leave the path absent.
                if !Self::original_backup_exists(&path)? {
                    return Ok(());
                }
            }
            Err(error) => return Err(error),
        }
        let recovery = match RecoveryStore::open(parent) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            recovery => recovery?,
        };
        Self::new(path).recover(&recovery)
    }

    fn validate_original(content: &str) -> io::Result<()> {
        for line in content
            .lines()
            .filter(|line| line.trim_start().starts_with('#'))
        {
            let comment = line.to_ascii_lowercase();
            if comment.contains("easytier magic dns")
                || comment.contains("networkmanager")
                || comment.contains("resolvconf")
                || comment.contains("systemd-resolved")
                || comment.contains("generated by")
                || comment.contains("managed by")
            {
                return Err(io::Error::other(format!(
                    "Managed resolv.conf is unsupported for direct Magic DNS takeover: {line}"
                )));
            }
        }
        let (config, _) = parse_resolv_conf(content).map_err(io::Error::other)?;
        if config
            .name_servers()
            .iter()
            .any(|server| !is_nonlocal_upstream(server.ip, &[DNS_DEFAULT_SERVER_IP.into()]))
        {
            return Err(io::Error::other(
                "Automatic resolv.conf takeover requires a routable upstream outside Magic DNS and local stubs",
            ));
        }
        Ok(())
    }

    fn desired_content(original: &str, cfg: &OSConfig) -> io::Result<String> {
        let upstream = takeover_upstream(original)?;
        let nameservers = cfg
            .nameservers
            .iter()
            .map(|value| value.parse::<IpAddr>().map_err(io::Error::other))
            .collect::<io::Result<Vec<_>>>()?;
        if nameservers.is_empty()
            || nameservers
                .iter()
                .any(|address| address.to_canonical() == upstream)
        {
            return Err(io::Error::other(
                "Magic DNS cannot forward to its own system DNS address",
            ));
        }
        let mut search = Vec::new();
        for domain in &cfg.search_domains {
            let domain = domain.trim_end_matches('.');
            if domain.is_empty()
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || !label
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
                })
            {
                return Err(io::Error::other("Invalid Magic DNS search domain"));
            }
            if !search.contains(&domain.to_owned()) {
                search.push(domain.to_owned());
            }
        }
        let original_config =
            resolv_conf::Config::parse(original.as_bytes()).map_err(io::Error::other)?;
        for domain in original_config.get_last_search_or_domain() {
            let domain = domain.to_owned();
            if !search.contains(&domain) {
                search.push(domain);
            }
        }
        let mut content = String::from(HEADER);
        content.push_str(&format!("{OWNER_PREFIX}{}\n", uuid::Uuid::new_v4()));
        content.push_str(SERVERS_PREFIX);
        content.push_str(
            &nameservers
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        );
        content.push('\n');
        for nameserver in nameservers {
            content.push_str(&format!("nameserver {nameserver}\n"));
        }
        if !search.is_empty() {
            content.push_str(&format!("search {}\n", search.join(" ")));
        }
        // Preserve options and all unrelated original lines verbatim. Search
        // domains are merged above rather than overridden by a later directive.
        for line in original.split_inclusive('\n') {
            if !matches!(
                line.split_whitespace().next(),
                Some("nameserver" | "search" | "domain")
            ) {
                content.push_str(line);
            }
        }
        Ok(content)
    }

    fn verify_replacement_target(
        &self,
        expected: &ResolverFile,
        record: &RecoveryRecord,
    ) -> io::Result<()> {
        let current = self.read_current(true)?;
        if current.as_ref() == Some(expected) {
            return Ok(());
        }
        if expected.is_managed()
            && let Some(replacement) = Self::external_replacement(current.as_ref(), record)
        {
            return Err(io::Error::other(replacement));
        }
        Err(io::Error::other(
            "resolv.conf changed outside EasyTier; preserving it",
        ))
    }

    fn replace(
        &self,
        recovery: &RecoveryStore,
        original: &ResolverFile,
        expected: &ResolverFile,
        content: String,
    ) -> io::Result<ResolverFile> {
        let initial = !expected.is_managed();
        let backup = recovery.backup_path();
        if initial && backup.try_exists()? {
            return Err(io::Error::other(
                "EasyTier DNS original backup already exists",
            ));
        }
        let name = format!("resolver-{}", uuid::Uuid::new_v4());
        let temporary = recovery.directory.join(&name);
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(expected.mode & 0o7777)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&temporary)?;
            let metadata = file.metadata()?;
            if metadata.uid() != expected.uid || metadata.gid() != expected.gid {
                chown(&temporary, Some(expected.uid), Some(expected.gid))?;
            }
            file.write_all(content.as_bytes())?;
            file.set_permissions(fs::Permissions::from_mode(expected.mode & 0o7777))?;
            file.sync_all()?;
            let replacement = ResolverFile::read_for_replacement(&temporary)?;
            let record = RecoveryRecord {
                target: self.path.clone(),
                original: original.clone(),
                previous: expected.clone(),
                pending: replacement.clone(),
                temporary: name,
            };
            self.verify_replacement_target(expected, &record)?;
            recovery.write(&record)?;
            self.verify_replacement_target(expected, &record)?;
            if initial {
                // Save the original inode before installing the first managed file.
                recovery.rename(&self.path, &backup)?;
                self.verify_missing_target()?;
            }
            recovery.rename(&temporary, &self.path)?;
            Ok(replacement)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
            let _ = recovery.directory_file.sync_all();
        }
        result
    }

    fn verify_missing_target(&self) -> io::Result<()> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::other(
                "resolv.conf was created outside EasyTier; preserving it",
            )),
        }
    }

    fn read_current(&self, replacing: bool) -> io::Result<Option<ResolverFile>> {
        match ResolverFile::read_file(&self.path, replacing) {
            Ok(file) => Ok(Some(file)),
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<ResolverSymlink>()) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn external_replacement(
        current: Option<&ResolverFile>,
        record: &RecoveryRecord,
    ) -> Option<ResolverReplaced> {
        let Some(current) = current else {
            return Some(ResolverReplaced {
                may_use_local_dns: true,
            });
        };
        if current.is_managed() || *current == record.previous || *current == record.pending {
            return None;
        }
        let config = resolv_conf::Config::parse(current.content.as_bytes()).ok()?;
        if config.nameservers.is_empty() {
            return None;
        }
        Some(ResolverReplaced {
            may_use_local_dns: !has_only_nonlocal_upstreams(
                &config,
                &own_servers(&record.pending.content),
            ),
        })
    }

    fn discard_replaced_record(
        recovery: &RecoveryStore,
        record: &RecoveryRecord,
        replacement: &ResolverReplaced,
    ) {
        if !replacement.may_use_local_dns
            && let Err(error) = recovery.remove(record)
        {
            tracing::warn!(?error, "Could not remove obsolete DNS recovery metadata");
        }
    }

    fn recover(&self, recovery: &RecoveryStore) -> io::Result<()> {
        let Some(record) = recovery.read(&self.path)? else {
            if recovery.backup_path().try_exists()?
                || ResolverFile::read(&self.path).is_ok_and(|file| file.is_managed())
            {
                return Err(io::Error::other("EasyTier DNS recovery record is missing"));
            }
            return Ok(());
        };
        let current = match self.read_current(false) {
            Ok(current) => {
                if let Some(replacement) = Self::external_replacement(current.as_ref(), &record) {
                    Self::discard_replaced_record(recovery, &record, &replacement);
                    return Ok(());
                }
                let current = current.expect("a symlink always relinquishes ownership");
                if !current.is_managed() {
                    Self::validate_original(&current.content)?;
                    return recovery.remove(&record);
                }
                // Mode changes on the temporary managed file, including ACLs,
                // do not change which resolver configuration owns its contents.
                if !current.same_owned_contents(&record.previous)
                    && !current.same_owned_contents(&record.pending)
                {
                    return Err(io::Error::other(
                        "resolv.conf no longer matches EasyTier's recovery record; preserving it",
                    ));
                }
                Some(current)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let backup = recovery.backup_path();
        if ResolverFile::read(&backup)? != record.original {
            return Err(io::Error::other(
                "EasyTier DNS original backup changed; preserving resolv.conf",
            ));
        }
        if let Some(current) = current {
            if self.read_current(false)?.as_ref() != Some(&current) {
                return Err(io::Error::other(
                    "resolv.conf changed outside EasyTier; preserving it",
                ));
            }
        } else {
            self.verify_missing_target()?;
        }
        recovery.rename(&backup, &self.path)?;
        recovery.remove(&record)
    }

    /// Loads the original file before takeover and verifies ownership after it.
    fn original_resolv_conf(&self) -> io::Result<Option<String>> {
        let mut state = self.state.lock().unwrap();
        if let Some(may_use_local_dns) = state.relinquished {
            return Err(io::Error::other(ResolverReplaced { may_use_local_dns }));
        }
        if state.applied.is_none() && state.recovery.is_none() {
            let current = match ResolverFile::read(&self.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // An elected replacement may find the path missing even
                    // though its process has already completed startup.
                    Self::recover_orphaned(self.path.clone())?;
                    ResolverFile::read(&self.path)?
                }
                current => current?,
            };
            if !current.is_managed() {
                // Reading upstreams does not require permission to create recovery
                // state. set_dns repeats the identity check under the takeover lock.
                takeover_upstream(&current.content)?;
                state.original = Some(current);
                return Ok(state.original.as_ref().map(|file| file.content.clone()));
            }
        }
        if state.recovery.is_none() {
            let parent = self
                .path
                .parent()
                .ok_or_else(|| io::Error::other("resolv.conf has no parent directory"))?;
            state.recovery = Some(RecoveryStore::open(parent)?);
        }
        let recovery = state.recovery.as_ref().unwrap();
        let record = recovery.read(&self.path)?;
        let current = self.read_current(false)?;
        if let Some(record) = &record
            && let Some(replacement) = Self::external_replacement(current.as_ref(), record)
        {
            Self::discard_replaced_record(recovery, record, &replacement);
            state.relinquish(&replacement);
            return Err(io::Error::other(replacement));
        }
        let current = current.ok_or_else(|| io::Error::other(ResolverSymlink))?;
        if let Some(applied) = &state.applied {
            let record = record
                .ok_or_else(|| io::Error::other("EasyTier DNS recovery record is missing"))?;
            if state.original.as_ref() != Some(&record.original) {
                return Err(io::Error::other(
                    "EasyTier DNS original recovery configuration changed; preserving resolv.conf",
                ));
            }
            if *applied != current {
                // A rename may have succeeded while a later directory fsync
                // failed. The durable record, rather than a guessed PID or
                // header alone, proves whether this is still our version.
                if !current.is_managed()
                    || (current != record.previous && current != record.pending)
                {
                    return Err(io::Error::other(
                        "resolv.conf changed outside EasyTier; system DNS is no longer owned by EasyTier",
                    ));
                }
                recovery.sync_directories()?;
                state.applied = Some(current);
            }
        } else {
            // A failed first set can leave a durable record even when no
            // successful application was recorded in memory.
            self.recover(state.recovery.as_ref().unwrap())?;
            let current = ResolverFile::read(&self.path)?;
            Self::validate_original(&current.content)?;
            state.original = Some(current);
        }
        Ok(state.original.as_ref().map(|file| file.content.clone()))
    }

    /// Takes over the file, or rewrites an owned file, for `cfg`.
    fn apply(&self, cfg: &OSConfig) -> io::Result<()> {
        let nsswitch = self.path.with_file_name("nsswitch.conf");
        if super::linux::ResolvedConfigurator::uses_resolved(
            "",
            &fs::read_to_string(nsswitch).unwrap_or_default(),
        ) {
            return Err(io::Error::other(
                "NSS now uses systemd-resolved; original resolv.conf was recovered, restart EasyTier to select resolved",
            ));
        }
        let mut state = self.state.lock().unwrap();
        if let Some(may_use_local_dns) = state.relinquished {
            return Err(io::Error::other(ResolverReplaced { may_use_local_dns }));
        }
        if state.original.is_none() {
            return Err(io::Error::other(
                "Original DNS must be loaded before resolv.conf takeover",
            ));
        }
        if state.recovery.is_none() {
            let parent = self
                .path
                .parent()
                .ok_or_else(|| io::Error::other("resolv.conf has no parent directory"))?;
            state.recovery = Some(RecoveryStore::open(parent)?);
            self.recover(state.recovery.as_ref().unwrap())?;
            let current = ResolverFile::read(&self.path)?;
            if state.original.as_ref() != Some(&current) {
                return Err(io::Error::other(
                    "resolv.conf changed outside EasyTier; reload original DNS before takeover",
                ));
            }
        }
        let original = state.original.as_ref().unwrap();
        let recovery = state.recovery.as_ref().unwrap();
        let content = Self::desired_content(&original.content, cfg)?;
        let expected = state.applied.as_ref().unwrap_or(original);
        let unchanged = if state.applied.is_some() {
            let record = recovery
                .read(&self.path)?
                .ok_or_else(|| io::Error::other("EasyTier DNS recovery record is missing"))?;
            if record.original != *original {
                return Err(io::Error::other(
                    "EasyTier DNS original recovery configuration changed; preserving resolv.conf",
                ));
            }
            // The first two lines identify the managed file. Compare only its
            // resolver settings, which do not include the matching DNS zones.
            let same_settings =
                expected.content.splitn(3, '\n').nth(2) == content.splitn(3, '\n').nth(2);
            (same_settings && (&record.previous == expected || &record.pending == expected))
                .then_some(record)
        } else {
            None
        };
        let result = if let Some(record) = unchanged {
            self.verify_replacement_target(expected, &record)
                .map(|()| expected.clone())
        } else {
            self.replace(recovery, original, expected, content)
        };
        let applied = match result {
            Ok(applied) => applied,
            Err(error) => {
                if let Some(replacement) = error.get_ref().and_then(|cause| cause.downcast_ref()) {
                    if let Ok(Some(record)) = recovery.read(&self.path) {
                        Self::discard_replaced_record(recovery, &record, replacement);
                    }
                    state.relinquish(replacement);
                }
                return Err(error);
            }
        };
        let initial = state.applied.is_none();
        state.applied = Some(applied);
        if initial {
            tracing::info!(
                "System DNS now uses Magic DNS for all domains; ordinary domains use its existing upstream forwarder"
            );
        }
        Ok(())
    }

    fn restore(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if let Some(recovery) = &state.recovery {
            if state.applied.is_some() && recovery.read(&self.path)?.is_none() {
                return Err(io::Error::other(
                    "EasyTier DNS recovery record is missing; preserving current resolv.conf",
                ));
            }
            self.recover(recovery)?;
        }
        // Dropping the file releases flock; the shared lock inode is permanent.
        *state = ResolverState::default();
        Ok(())
    }
}

/// Once another writer replaces the file, it owns system DNS. That is the
/// outcome of a takeover rather than a failure to report on every update.
fn ignore_replaced(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if error
                .get_ref()
                .is_some_and(|cause| cause.is::<ResolverReplaced>()) =>
        {
            Ok(())
        }
        result => result,
    }
}

impl SystemConfig for ResolvConfConfigurator {
    /// Recovers an interrupted takeover and loads the original file. Readers
    /// use [`Self::read_system_conf`]; this only prepares the takeover.
    fn prepare(&self) -> io::Result<()> {
        ignore_replaced(self.original_resolv_conf().map(drop))
    }

    /// Detects external replacement and confirms that the file is still owned.
    fn refresh(&self) -> io::Result<()> {
        ignore_replaced(self.original_resolv_conf().map(drop))
    }

    fn set_dns(&self, cfg: &OSConfig) -> io::Result<()> {
        ignore_replaced(self.apply(cfg))
    }

    fn close(&self) -> io::Result<()> {
        self.restore()
    }
}

fn is_nonlocal_upstream(address: IpAddr, own: &[IpAddr]) -> bool {
    let address = address.to_canonical();
    !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V6(ipv6) if ipv6.is_unicast_link_local())
        && !own.iter().any(|own| own.to_canonical() == address)
}

fn has_only_nonlocal_upstreams(config: &resolv_conf::Config, own: &[IpAddr]) -> bool {
    !config.nameservers.is_empty()
        && config
            .nameservers
            .iter()
            .map(IpAddr::from)
            .all(|address| is_nonlocal_upstream(address, own))
}

/// The Magic DNS addresses named in a managed file's header.
fn own_servers(content: &str) -> Vec<IpAddr> {
    content
        .lines()
        .take_while(|line| line.starts_with('#'))
        .find_map(|line| line.strip_prefix(SERVERS_PREFIX))
        .map(|servers| {
            servers
                .split_whitespace()
                .filter_map(|server| server.parse().ok())
                .collect()
        })
        .unwrap_or_else(|| vec![DNS_DEFAULT_SERVER_IP.into()])
}

fn takeover_upstream(content: &str) -> io::Result<IpAddr> {
    ResolvConfConfigurator::validate_original(content)?;
    let original = resolv_conf::Config::parse(content.as_bytes()).map_err(io::Error::other)?;
    if original.use_vc {
        return Err(io::Error::other(
            "The Magic DNS endpoint cannot serve TCP-only resolv.conf queries",
        ));
    }
    if original.trust_ad {
        return Err(io::Error::other(
            "Automatic Magic DNS is disabled for resolv.conf with trust-ad",
        ));
    }
    if original.no_reload {
        return Err(io::Error::other(
            "Automatic Magic DNS is disabled for resolv.conf with no-reload",
        ));
    }
    let mut upstreams = original
        .nameservers
        .iter()
        .map(|address| IpAddr::from(address).to_canonical());
    let upstream = upstreams
        .next()
        .filter(|first| upstreams.all(|address| address == *first))
        .ok_or_else(|| {
            io::Error::other("Automatic Magic DNS requires exactly one resolv.conf upstream")
        })?;
    Ok(upstream)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> OSConfig {
        OSConfig {
            nameservers: vec!["100.100.100.101".to_owned()],
            search_domains: vec!["et.net.".to_owned()],
            match_domains: vec!["et.net.".to_owned()],
        }
    }

    #[test]
    fn configures_forwarding_search_options_and_restores_original() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "# original\nnameserver 192.0.2.53\nsearch . lan.test\noptions timeout:1 attempts:2 ndots:2\n";
        fs::write(&path, original)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        assert_eq!(
            configurator.original_resolv_conf()?,
            Some(original.to_owned())
        );
        configurator.apply(&config())?;
        let applied = fs::read_to_string(&path)?;
        assert!(applied.contains("nameserver 100.100.100.101\n"));
        assert!(!applied.contains("nameserver 192.0.2.53\n"));
        assert!(applied.contains("search et.net . lan.test\n"));
        assert!(applied.contains("options timeout:1 attempts:2 ndots:2\n"));
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o640);
        assert_eq!(
            configurator.original_resolv_conf()?,
            Some(original.to_owned())
        );
        let applied_inode = fs::metadata(&path)?.ino();
        let journal = directory
            .path()
            .join(RECOVERY_DIRECTORY)
            .join("recovery.json");
        let journal_inode = fs::metadata(&journal)?.ino();
        let journal_contents = fs::read(&journal)?;
        let mut updated = config();
        updated.match_domains.push("another.test.".to_owned());
        configurator.apply(&updated)?;
        assert_eq!(fs::read_to_string(&path)?, applied);
        assert_eq!(fs::metadata(&path)?.ino(), applied_inode);
        assert_eq!(fs::read(&journal)?, journal_contents);
        assert_eq!(fs::metadata(&journal)?.ino(), journal_inode);
        updated.search_domains = vec!["new.test.".to_owned()];
        configurator.apply(&updated)?;
        assert!(fs::read_to_string(&path)?.contains("search new.test . lan.test\n"));
        configurator.close()?;
        configurator.close()?;
        assert_eq!(fs::read_to_string(&path)?, original);
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o640);
        Ok(())
    }

    #[test]
    fn preserves_external_changes_before_during_and_after_takeover() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        fs::write(&path, "nameserver 192.0.2.53\n")?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        configurator.original_resolv_conf()?;
        fs::write(&path, "nameserver 192.0.2.54\n")?;
        assert!(configurator.apply(&config()).is_err());
        configurator.original_resolv_conf()?;
        configurator.apply(&config())?;
        configurator.original_resolv_conf()?;
        let replacement = directory.path().join("replacement");
        let external = "nameserver 192.0.2.55\n";
        fs::write(&replacement, external)?;
        fs::rename(&replacement, &path)?;
        let error = configurator.apply(&config()).unwrap_err();
        assert!(error.get_ref().is_some_and(|cause| {
            cause
                .downcast_ref::<ResolverReplaced>()
                .is_some_and(|replacement| !replacement.may_use_local_dns)
        }));
        assert!(configurator.original_resolv_conf().is_err());
        configurator.close()?;
        drop(configurator);
        assert_eq!(fs::read_to_string(&path)?, external);
        let restarted = ResolvConfConfigurator::new(path.clone());
        assert_eq!(restarted.original_resolv_conf()?.as_deref(), Some(external));
        restarted.apply(&config())?;
        restarted.close()?;
        assert_eq!(fs::read_to_string(&path)?, external);
        Ok(())
    }

    #[test]
    fn restores_original_inode_after_metadata_changes_to_managed_file() -> io::Result<()> {
        use std::ffi::CString;

        for phase in ["before_read", "before_set", "before_exit", "before_restart"] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("resolv.conf");
            let original = "nameserver 192.0.2.53\n";
            fs::write(&path, original)?;
            let original_mode = fs::metadata(&path)?.mode();
            let original_inode = fs::metadata(&path)?.ino();
            let configurator = ResolvConfConfigurator::new(path.clone());
            let applied = matches!(phase, "before_exit" | "before_restart");
            if phase != "before_read" {
                assert_eq!(
                    configurator.original_resolv_conf()?,
                    Some(original.to_owned())
                );
            }
            if applied {
                configurator.apply(&config())?;
                let backup = directory
                    .path()
                    .join(RECOVERY_DIRECTORY)
                    .join(ORIGINAL_BACKUP);
                assert_eq!(fs::metadata(backup)?.ino(), original_inode);
            }
            let file = File::open(&path)?;
            let name = CString::new("user.easytier-test").unwrap();
            let value = b"preserve";
            let result = unsafe {
                nix::libc::fsetxattr(
                    file.as_raw_fd(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            let snapshot = ResolverFile::read(&path)?;
            // Refusing metadata replacement must not disable original upstream reads.
            assert_eq!(
                configurator.original_resolv_conf()?,
                Some(original.to_owned())
            );
            assert!(configurator.apply(&config()).is_err());
            assert!(ResolverFile::read(&path)? == snapshot);
            if applied {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            }
            if phase == "before_restart" {
                drop(configurator);
                ResolvConfConfigurator::recover_orphaned(path.clone())?;
            } else {
                configurator.close()?;
            }
            assert_eq!(fs::read_to_string(&path)?, original);
            assert_eq!(fs::metadata(&path)?.ino(), original_inode);
            assert_eq!(fs::metadata(&path)?.mode(), original_mode);
            assert!(
                !directory
                    .path()
                    .join(RECOVERY_DIRECTORY)
                    .join("recovery.json")
                    .exists()
            );
            let mut actual = [0_u8; 8];
            let size = unsafe {
                nix::libc::fgetxattr(
                    File::open(&path)?.as_raw_fd(),
                    name.as_ptr(),
                    actual.as_mut_ptr().cast(),
                    actual.len(),
                )
            };
            if applied {
                assert_eq!(size, -1);
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(nix::libc::ENODATA)
                );
            } else {
                assert_eq!(size, value.len() as isize);
                assert_eq!(&actual, value);
            }
        }
        Ok(())
    }

    #[test]
    fn recovers_original_after_owner_dies_and_dynamic_updates() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 192.0.2.53\nsearch lan.test\noptions timeout:1\n";
        fs::write(&path, original)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        configurator.original_resolv_conf()?;
        configurator.apply(&config())?;
        let lock = directory.path().join(".easytier-dns/lock");
        let lock_inode = fs::metadata(&lock)?.ino();
        let mut updated = config();
        updated.search_domains = vec!["new.test.".to_owned()];
        configurator.apply(&updated)?;
        let record: RecoveryRecord = serde_json::from_slice(&fs::read(
            directory.path().join(".easytier-dns/recovery.json"),
        )?)
        .map_err(io::Error::other)?;
        assert_eq!(record.original.content, original);
        // Dropping without close models the OS releasing a dead owner's lock;
        // the production file and durable recovery record remain in place.
        ResolvConfConfigurator::recover_orphaned(path.clone())?;
        assert!(ResolvConfConfigurator::needs_recovery(&fs::read_to_string(
            &path
        )?));
        drop(configurator);
        ResolvConfConfigurator::recover_orphaned(path.clone())?;
        assert_eq!(fs::read_to_string(&path)?, original);
        let restarted = ResolvConfConfigurator::new(path.clone());
        restarted.check_support()?;
        assert_eq!(restarted.original_resolv_conf()?, Some(original.to_owned()));
        assert_eq!(fs::read_to_string(&path)?, original);
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o640);
        assert_eq!(fs::metadata(lock)?.ino(), lock_inode);
        assert!(
            !directory
                .path()
                .join(".easytier-dns/recovery.json")
                .exists()
        );
        restarted.close()?;
        Ok(())
    }

    #[test]
    fn clean_original_is_readable_without_recovery_storage() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 192.0.2.53\nsearch lan.test\n";
        fs::write(&path, original)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        fs::write(directory.path().join(".easytier-dns"), "not a directory")?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        assert_eq!(
            configurator.original_resolv_conf()?,
            Some(original.to_owned())
        );
        assert!(configurator.apply(&config()).is_err());
        assert_eq!(fs::read_to_string(path)?, original);
        Ok(())
    }

    #[test]
    fn managed_original_still_requires_recovery_storage() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let managed = format!(
            "{HEADER}{OWNER_PREFIX}{}\nnameserver 100.100.100.101\n",
            uuid::Uuid::new_v4()
        );
        fs::write(&path, &managed)?;
        fs::write(directory.path().join(".easytier-dns"), "not a directory")?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        assert!(configurator.original_resolv_conf().is_err());
        assert_eq!(fs::read_to_string(path)?, managed);
        Ok(())
    }

    #[test]
    fn host_lock_excludes_another_owner_and_keeps_the_same_inode() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        fs::write(&path, "nameserver 192.0.2.53\n")?;
        let first = ResolvConfConfigurator::new(path.clone());
        let second = ResolvConfConfigurator::new(path.clone());
        first.original_resolv_conf()?;
        second.original_resolv_conf()?;
        first.apply(&config())?;
        let lock = directory.path().join(".easytier-dns/lock");
        let inode = fs::metadata(&lock)?.ino();
        assert!(second.original_resolv_conf().is_err());
        assert!(second.apply(&config()).is_err());
        first.close()?;
        second.original_resolv_conf()?;
        second.apply(&config())?;
        second.close()?;
        assert_eq!(fs::metadata(lock)?.ino(), inode);
        assert_eq!(fs::read_to_string(path)?, "nameserver 192.0.2.53\n");
        Ok(())
    }

    #[test]
    fn recovers_file_but_refuses_takeover_after_nss_switches_to_resolved() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 192.0.2.53\n";
        fs::write(&path, original)?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        configurator.original_resolv_conf()?;
        configurator.apply(&config())?;
        drop(configurator);
        fs::write(
            directory.path().join("nsswitch.conf"),
            "hosts: files resolve [!UNAVAIL=return] dns\n",
        )?;
        assert!(ResolvConfConfigurator::needs_recovery(&fs::read_to_string(
            &path
        )?));
        let restarted = ResolvConfConfigurator::new(path.clone());
        assert_eq!(restarted.original_resolv_conf()?, Some(original.to_owned()));
        assert!(restarted.apply(&config()).is_err());
        restarted.close()?;
        assert_eq!(fs::read_to_string(path)?, original);
        Ok(())
    }

    #[test]
    fn prepublication_recovery_keeps_original_file_unchanged() -> io::Result<()> {
        for (original_moved, startup_recovery) in [(false, false), (true, true), (true, false)] {
            verify_prepublication_recovery(original_moved, startup_recovery)?;
        }
        Ok(())
    }

    fn verify_prepublication_recovery(
        original_moved: bool,
        startup_recovery: bool,
    ) -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 192.0.2.53\n";
        fs::write(&path, original)?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        configurator.original_resolv_conf()?;
        let original_inode = fs::metadata(&path)?.ino();
        {
            let mut state = configurator.state.lock().unwrap();
            assert!(state.recovery.is_none());
            // Model the lock acquired at the start of set_dns before the crash.
            state.recovery = Some(RecoveryStore::open(directory.path())?);
            let recovery = state.recovery.as_ref().unwrap();
            let original = state.original.as_ref().unwrap();
            let temporary = format!("resolver-{}", uuid::Uuid::new_v4());
            let pending = recovery.directory.join(&temporary);
            fs::write(
                &pending,
                ResolvConfConfigurator::desired_content(&original.content, &config())?,
            )?;
            recovery.write(&RecoveryRecord {
                target: path.clone(),
                original: original.clone(),
                previous: original.clone(),
                pending: ResolverFile::read(&pending)?,
                temporary,
            })?;
            if original_moved {
                recovery.rename(&path, &recovery.backup_path())?;
                let contender = ResolvConfConfigurator::new(path.clone());
                contender.check_support()?;
                assert!(contender.original_resolv_conf().is_err());
                assert!(!path.exists());
            }
        }
        drop(configurator);
        if startup_recovery {
            ResolvConfConfigurator::recover_orphaned(path.clone())?;
        }
        let restarted = ResolvConfConfigurator::new(path.clone());
        restarted.check_support()?;
        restarted.original_resolv_conf()?;
        assert_eq!(fs::read_to_string(&path)?, original);
        assert_eq!(
            fs::read_dir(directory.path().join(".easytier-dns"))?.count(),
            if original_moved { 1 } else { 3 },
        );
        let mut rejected = config();
        rejected.nameservers.push("192.0.2.53".to_owned());
        // The first set reconciles recovery before rejecting this self-loop,
        // so the pending record is cleaned without publishing the pending file.
        assert!(restarted.apply(&rejected).is_err());
        assert_eq!(fs::read_to_string(path)?, original);
        assert_eq!(
            fs::metadata(directory.path().join("resolv.conf"))?.ino(),
            original_inode
        );
        assert_eq!(
            fs::read_dir(directory.path().join(".easytier-dns"))?.count(),
            1,
        );
        restarted.close()?;
        Ok(())
    }

    #[test]
    fn missing_corrupt_or_untrusted_recovery_never_overwrites_resolver() -> io::Result<()> {
        for damage in ["missing", "corrupt", "permissions", "backup"] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("resolv.conf");
            fs::write(&path, "nameserver 192.0.2.53\n")?;
            let configurator = ResolvConfConfigurator::new(path.clone());
            configurator.original_resolv_conf()?;
            configurator.apply(&config())?;
            let managed = fs::read_to_string(&path)?;
            drop(configurator);
            let record = directory.path().join(".easytier-dns/recovery.json");
            match damage {
                "missing" => fs::remove_file(&record)?,
                "corrupt" => fs::write(&record, "{broken")?,
                "backup" => fs::remove_file(
                    directory
                        .path()
                        .join(RECOVERY_DIRECTORY)
                        .join(ORIGINAL_BACKUP),
                )?,
                _ => fs::set_permissions(&record, fs::Permissions::from_mode(0o666))?,
            }
            let restarted = ResolvConfConfigurator::new(path.clone());
            assert!(restarted.original_resolv_conf().is_err());
            let _ = restarted.close();
            assert_eq!(fs::read_to_string(path)?, managed);
        }
        Ok(())
    }

    #[test]
    fn refuses_managers_symlinks_and_local_upstream_loops() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        for content in [
            "# Generated by NetworkManager\nnameserver 192.0.2.53\n",
            "# Generated by resolvconf\nnameserver 192.0.2.53\n",
            "nameserver 127.0.0.1\n",
            "nameserver ::ffff:127.0.0.1\n",
            "nameserver ::1\n",
            "nameserver fe80::1%eth0\n",
            "nameserver 100.100.100.101\n",
            "nameserver ::ffff:100.100.100.101\n",
            "nameserver 192.0.2.53\noptions timeout:1 use-vc\n",
            "nameserver 192.0.2.53\noptions timeout:1 trust-ad\n",
            "nameserver 192.0.2.53\noptions timeout:1 no-reload\n",
            "nameserver 192.0.2.53\noptions timeout:1 no-reload:1\n",
            "options timeout:1\n",
        ] {
            fs::write(&path, content)?;
            let configurator = ResolvConfConfigurator::new(path.clone());
            assert!(configurator.check_support().is_err());
            assert!(configurator.original_resolv_conf().is_err());
            assert!(configurator.apply(&config()).is_err());
            configurator.close()?;
            assert_eq!(fs::read_to_string(&path)?, content);
        }
        fs::remove_file(&path)?;
        assert_eq!(
            ResolvConfConfigurator::new(path.clone())
                .check_support()
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound,
        );
        let target = directory.path().join("managed");
        fs::write(&target, "nameserver 192.0.2.53\n")?;
        std::os::unix::fs::symlink(&target, &path)?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        assert!(configurator.original_resolv_conf().is_err());
        configurator.close()?;
        assert!(fs::symlink_metadata(&path)?.file_type().is_symlink());
        assert_eq!(fs::read_to_string(&target)?, "nameserver 192.0.2.53\n");
        Ok(())
    }

    fn upstreams(path: &Path) -> io::Result<Vec<IpAddr>> {
        let (config, _) = ResolvConfConfigurator::read_system_conf(path)?;
        let mut upstreams: Vec<_> = config
            .name_servers()
            .iter()
            .map(|server| server.ip)
            .collect();
        upstreams.dedup();
        Ok(upstreams)
    }

    #[test]
    fn readers_see_the_original_upstream_through_a_takeover() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 192.0.2.53\nsearch lan.test\n";
        fs::write(&path, original)?;
        let upstream: IpAddr = "192.0.2.53".parse().unwrap();
        assert_eq!(upstreams(&path)?, [upstream]);

        let configurator = ResolvConfConfigurator::new(path.clone());
        configurator.prepare()?;
        configurator.apply(&config())?;
        assert!(ResolvConfConfigurator::needs_recovery(&fs::read_to_string(
            &path
        )?));
        assert_eq!(upstreams(&path)?, [upstream]);

        // A process that does not own system DNS cannot take the host lock,
        // but still reads the original upstream.
        let contender = ResolvConfConfigurator::new(path.clone());
        assert!(contender.prepare().is_err());
        assert_eq!(upstreams(&path)?, [upstream]);

        // The original is moved away just before the managed file is installed.
        let aside = directory.path().join("aside");
        fs::rename(&path, &aside)?;
        assert_eq!(upstreams(&path)?, [upstream]);
        fs::rename(&aside, &path)?;

        configurator.refresh()?;
        configurator.close()?;
        assert_eq!(fs::read_to_string(&path)?, original);
        assert_eq!(upstreams(&path)?, [upstream]);
        Ok(())
    }

    #[test]
    fn configured_magic_dns_addresses_identify_the_managed_file() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 192.0.2.53\n";
        fs::write(&path, original)?;
        let configurator = ResolvConfConfigurator::new(path.clone());
        configurator.prepare()?;
        configurator.apply(&OSConfig {
            nameservers: vec!["10.126.0.53".to_owned(), "fd00::53".to_owned()],
            ..config()
        })?;
        let applied = fs::read_to_string(&path)?;
        assert!(applied.contains(&format!("{SERVERS_PREFIX}10.126.0.53 fd00::53\n")));
        assert!(ResolvConfConfigurator::needs_recovery(&applied));
        assert_eq!(upstreams(&path)?, ["192.0.2.53".parse::<IpAddr>().unwrap()]);

        // A writer that keeps the header but replaces the servers owns the file.
        let replaced = applied.replace(
            "nameserver 10.126.0.53\nnameserver fd00::53\n",
            "nameserver 192.0.2.54\n",
        );
        assert_ne!(replaced, applied);
        assert!(!ResolvConfConfigurator::needs_recovery(&replaced));

        // An owner that dies leaves the managed file to startup recovery.
        drop(configurator);
        ResolvConfConfigurator::recover_orphaned(path.clone())?;
        assert_eq!(fs::read_to_string(&path)?, original);
        Ok(())
    }
}
