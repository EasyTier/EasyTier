//! Stage and validate on the destination filesystem, then switch files and service together.
use crate::{
    jobs,
    legacy::Legacy,
    network::Network,
    package::Package,
    platform::{self, CLI, CORE, INSTALLER, IgnoreInterrupts, RECORD},
    service::{self, Service},
    ui,
};
use anyhow::{Context, Result, ensure};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Record {
    pub dir: PathBuf,
    pub service: Option<String>,
    pub version: String,
    pub channel: String,
    pub sha256: String,
    pub files: Vec<String>,
    pub networks: Vec<String>,
    pub backups: Vec<PathBuf>,
}

fn program(name: &str) -> bool {
    name == INSTALLER || crate::package::program(name)
}

pub fn read_record(dir: &Path) -> Result<Option<Record>> {
    let path = dir.join(RECORD);
    if !path.try_exists()? {
        return Ok(None);
    }
    let record: Record = toml::from_str(&fs::read_to_string(path)?).context(t!("bad_record"))?;
    ensure!(
        record.dir == dir && record.files.iter().all(|f| program(f)),
        t!("bad_record")
    );
    Ok(Some(record))
}

pub fn load(dir: &Path) -> Result<Vec<Network>> {
    let mut networks = vec![];
    for folder in ["config", "config-disabled"] {
        let path = dir.join(folder);
        if !path.try_exists()? {
            continue;
        }
        ensure!(!path.is_symlink(), t!("dir_error"));
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            if path.extension().is_some_and(|s| s == "toml") {
                ensure!(!path.is_symlink(), t!("dir_error"));
                let name = path
                    .file_name()
                    .unwrap()
                    .to_str()
                    .context(t!("dir_error"))?;
                networks.push(Network::parse(
                    name.into(),
                    folder == "config",
                    fs::read_to_string(path)?,
                )?);
            }
        }
    }
    networks.sort_by_key(|n| n.file.clone());
    Ok(networks)
}

fn path(net: &Network) -> PathBuf {
    Path::new(if net.enabled {
        "config"
    } else {
        "config-disabled"
    })
    .join(&net.file)
}

// A move between config directories must never replace a different
// network. Ask the destination filesystem so case folding and Unicode
// normalization match the volume that will receive the rename.
fn check_destinations(dir: &Path, old: &[Network], proposed: &[Network]) -> Result<()> {
    let baseline = old.iter().map(path).collect::<BTreeSet<_>>();
    for target in proposed.iter().map(path) {
        if !baseline.contains(&target) {
            let destination = dir.join(target);
            ensure!(
                !destination.is_symlink() && !destination.try_exists()?,
                t!("duplicate")
            );
        }
    }
    Ok(())
}

pub fn check(core: &Path, dir: &Path, nets: &[Network]) -> Result<()> {
    let mut files = BTreeSet::new();
    let mut listeners = BTreeSet::new();
    let mut ids = BTreeSet::new();
    jobs::step("job_check");
    for (index, net) in nets.iter().enumerate() {
        jobs::checking(&net.file, index as u64, nets.len() as u64);
        ensure!(files.insert(&net.file), t!("duplicate"));
        if net.enabled
            && let Some(id) = net.instance_id()
        {
            ensure!(ids.insert(id), t!("duplicate_id"));
        }
        if cfg!(target_os = "freebsd") && net.enabled {
            for addr in net
                .listeners()
                .filter(|s| s.starts_with("tcp://") && !s.ends_with(":0"))
            {
                ensure!(
                    listeners.insert(addr),
                    "{} {} {}",
                    t!("check"),
                    addr,
                    t!("overlap")
                );
            }
        }
        let tmp = tempfile::Builder::new().suffix(".toml").tempfile_in(dir)?;
        platform::private(tmp.path())?;
        fs::write(tmp.path(), &net.text)?;
        let result = Command::new(core)
            .args(["--disable-env-parsing", "--check-config", "--config-file"])
            .arg(tmp.path())
            .output()
            .context(t!("check"))?;
        ensure!(result.status.success(), "{} {}", t!("check"), net.file);
        jobs::progress(index as u64 + 1, nets.len() as u64, 0);
    }
    Ok(())
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    pub nets: Vec<Network>,
    pub server: Option<String>,
    pub archive: Vec<String>,
    pub stop: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Installation {
    pub dir: PathBuf,
    pub record: Option<Record>,
    pub service: Service,
    pub files_only: bool,
    pub legacy: Option<Legacy>,
    pub old: Plan,
    pub takeover: bool,
    pub imported: Option<BTreeMap<PathBuf, String>>,
    manifest: Manifest,
    pub replace: bool,
}

impl Installation {
    pub fn inspect(dir: &Path, name: Option<&str>, files_only: bool) -> Result<Self> {
        let record = read_record(dir)?;
        let saved = record.as_ref().and_then(|r| r.service.as_deref());
        if let (Some(old), Some(new)) = (saved, name) {
            ensure!(old == new, t!("bad_record"));
        }
        let files_only = files_only || record.is_some() && saved.is_none();
        ensure!(!files_only || saved.is_none(), t!("bad_record"));
        let svc = Service::probe(name.or(saved).unwrap_or(service::DEFAULT))?;
        let legacy = Legacy::detect(dir)?;
        let server = if files_only {
            None
        } else {
            svc.argument("--config-server")
                .or_else(|| svc.argument("-w"))
                .map(|s| {
                    if service::init() == "systemd" {
                        s.replace("%%", "%")
                    } else {
                        s
                    }
                })
        };
        let manifest = Manifest::capture(dir, record.as_ref(), files_only)?;
        Ok(Self {
            manifest,
            dir: dir.into(),
            record,
            service: svc,
            files_only,
            legacy,
            old: Plan {
                nets: load(dir)?,
                server,
                ..Default::default()
            },
            takeover: false,
            imported: None,
            replace: false,
        })
    }
    pub fn conflict(&self) -> bool {
        let external = self.record.is_none()
            && (!self.manifest.files.is_empty()
                || !self.old.nets.is_empty()
                || self.legacy.is_some());
        external
            || !self.files_only
                && self.service.registered
                && (self.record.is_none() || !self.service.manages(&self.dir))
    }
    fn import_sources(&self) -> Result<BTreeMap<PathBuf, String>> {
        let mut files = self.service.import_files()?;
        if let Some(dir) = self.service.argument("--config-dir").map(PathBuf::from)
            && dir != self.dir.join("config")
        {
            ensure!(
                dir.is_absolute() && dir.is_dir() && !dir.is_symlink(),
                t!("external")
            );
            for entry in fs::read_dir(dir)? {
                let source = entry?.path();
                if source.extension().is_some_and(|s| s == "toml") {
                    files.push(source);
                }
            }
        }
        let mut sources = BTreeMap::new();
        for source in files {
            ensure!(
                source.is_absolute() && source.is_file() && !source.is_symlink(),
                t!("external")
            );
            if !self
                .old
                .nets
                .iter()
                .any(|n| self.dir.join(path(n)) == source)
            {
                sources.insert(source.clone(), fs::read_to_string(source)?);
            }
        }
        Ok(sources)
    }

    pub fn plan(&mut self) -> Result<Plan> {
        let mut plan = self.old.clone();
        if self.replace {
            return Ok(Plan::default());
        }
        if self.takeover && !self.files_only {
            if let Some(legacy) = &self.legacy {
                ui::warn(&t!("old_script"));
                for text in &legacy.configs {
                    plan.nets.push(Network::legacy(text)?);
                }
            }
            let sources = self.import_sources()?;
            for (path, text) in &sources {
                ui::info(&format!("{} {}", t!("external"), path.display()));
                plan.nets.push(Network::legacy(text)?);
            }
            self.imported = Some(sources);
        }
        Ok(plan)
    }
    pub fn removals(&self) -> Vec<PathBuf> {
        self.manifest.files.keys().cloned().collect()
    }

    pub fn verify(&self) -> Result<()> {
        let current = Service::probe(&self.service.name)?;
        let nets = load(&self.dir)?;
        ensure!(
            current == self.service
                && read_record(&self.dir)? == self.record
                && self.manifest
                    == Manifest::capture(&self.dir, self.record.as_ref(), self.files_only)?
                && (self.imported.is_none()
                    || self.imported.as_ref() == Some(&self.import_sources()?))
                && Legacy::detect(&self.dir)? == self.legacy
                && nets.len() == self.old.nets.len()
                && nets
                    .iter()
                    .zip(&self.old.nets)
                    .all(|(a, b)| path(a) == path(b) && a.text == b.text),
            t!("changed")
        );
        Ok(())
    }

    pub fn apply(&self, plan: &Plan, package: Option<&Package>, restart: bool) -> Result<()> {
        let dir = &self.dir;
        let _guard = IgnoreInterrupts::new();
        let stage = tempfile::Builder::new()
            .prefix(".easytier-installer-")
            .tempdir_in(dir)?;
        platform::private(stage.path())?;
        if package.is_none() {
            ensure!(
                [CORE, CLI]
                    .iter()
                    .all(|name| platform::trusted(&dir.join(name))),
                t!("dir_error")
            );
        }
        let mut record = self.record.clone().unwrap_or_default();
        let core = if let Some(pkg) = package {
            let (version, sha256, mut files) = pkg.extract(stage.path())?;
            fs::copy(std::env::current_exe()?, stage.path().join(INSTALLER))?;
            files.push(INSTALLER.into());
            record = Record {
                dir: dir.clone(),
                service: (!self.files_only).then(|| self.service.name.clone()),
                version,
                channel: pkg.channel.clone(),
                sha256,
                files,
                networks: vec![],
                backups: record.backups,
            };
            stage.path().join(CORE)
        } else {
            dir.join(CORE)
        };
        if !self.files_only {
            if let Some(server) = &plan.server {
                service::validate_server(server)?;
            }
            check_destinations(dir, &self.old.nets, &plan.nets)?;
            check(&core, stage.path(), &plan.nets)?;
            record.networks = plan.nets.iter().map(|n| n.file.clone()).collect();
        }
        self.verify()?;
        let backup = stage.path().join("previous");
        fs::create_dir(&backup)?;
        platform::private(&backup)?;
        let manage = !self.files_only && restart;
        let register =
            manage && (!self.service.registered || self.takeover || plan.server != self.old.server);
        if register {
            self.service.snapshot(&backup)?;
        }
        // Keep a usable CLI outside the replacement journal. The old service
        // may be registered from an entirely different installation root.
        let recovery = stage.path().join("recovery");
        let cli = if self.service.registered && manage && package.is_some() {
            fs::create_dir(&recovery)?;
            fs::copy(stage.path().join(CLI), recovery.join(CLI))?;
            recovery.as_path()
        } else {
            dir.as_path()
        };
        if self.replace {
            let saved = home_backup()?;
            for folder in ["config", "config-disabled"] {
                copy_configs(&dir.join(folder), &saved.join(folder))?;
            }
            jobs::note("job_backup", &saved);
            ui::info(&format!("{} {}", t!("backup"), saved.display()));
        }
        if self.takeover {
            for folder in ["config", "config-disabled"] {
                copy_configs(&dir.join(folder), &backup.join(folder))?;
            }
        }
        let snapshot = (self.takeover || plan.server != self.old.server)
            .then(|| PathBuf::from(format!("backup-{}", stamp())));
        let removed = (!plan.archive.is_empty())
            .then(|| Path::new("backup").join(format!("config-removed-{}", stamp())));
        record
            .backups
            .extend(snapshot.iter().chain(removed.iter()).cloned());
        let mut journal = Journal {
            dir,
            backup: &backup,
            entries: vec![],
        };
        let mut touched = false;
        let mut legacy = false;
        let mut registered = false;
        jobs::step("job_replace");
        let result = (|| -> Result<()> {
            if !self.files_only
                && self.takeover
                && let Some(old) = &self.legacy
            {
                legacy = true;
                old.suspend(&backup)?;
            }
            if manage && self.service.registered {
                touched = true;
                if register && !cfg!(windows) {
                    self.service.uninstall(cli)?;
                } else {
                    self.service.stop(cli)?;
                }
            }
            if package.is_some() {
                for name in &record.files {
                    journal.swap(Path::new(name), Some(&stage.path().join(name)))?;
                }
            }
            if !self.files_only {
                for folder in ["config", "config-disabled"] {
                    fs::create_dir_all(dir.join(folder))?;
                }
                for old in &self.old.nets {
                    if !plan.nets.iter().any(|n| path(n) == path(old)) {
                        journal.swap(&path(old), None)?;
                    }
                }
                for net in &plan.nets {
                    if self
                        .old
                        .nets
                        .iter()
                        .any(|o| path(o) == path(net) && o.text == net.text)
                    {
                        continue;
                    }
                    let staged = stage.path().join(&net.file);
                    platform::write(&staged, &net.text)?;
                    journal.swap(&path(net), Some(&staged))?;
                }
            }
            if register {
                jobs::step("job_register");
                registered = true;
                self.service.install(dir, plan.server.as_deref())?;
            }
            if manage && !plan.stop {
                jobs::step("job_start");
                touched = true;
                self.service.start(dir)?;
            }
            jobs::step("job_save");
            let staged = stage.path().join(RECORD);
            platform::write(&staged, &toml::to_string(&record)?)?;
            journal.swap(Path::new(RECORD), Some(&staged))?;
            if let Some(relative) = removed {
                let archive = dir.join(relative);
                fs::create_dir_all(&archive)?;
                platform::private(&archive)?;
                for name in &plan.archive {
                    if let Some(net) = self.old.nets.iter().find(|n| &n.file == name) {
                        platform::write(&archive.join(name), &net.text)?;
                    }
                }
                jobs::note("job_backup", &archive);
                ui::info(&format!("{} {}", t!("backup"), archive.display()));
            }
            if let Some(relative) = snapshot {
                let saved = dir.join(relative);
                fs::rename(&backup, &saved)?;
                jobs::note("job_backup", &saved);
                ui::info(&format!("{} {}", t!("backup"), saved.display()));
            }
            Ok(())
        })();
        if let Err(error) = result {
            jobs::restore();
            let mut ok = true;
            if registered && !(cfg!(windows) && self.service.registered) {
                if Service::probe(&self.service.name).is_ok_and(|s| s.belongs(dir)) {
                    ok &= self.service.uninstall(dir).is_ok();
                    #[cfg(windows)]
                    {
                        ok &= service::clear_work_dir(&self.service.name, dir).is_ok();
                    }
                }
            } else if touched {
                ok &= self.service.stop(cli).is_ok();
            }
            ok &= journal.undo();
            if touched && self.service.registered {
                if register
                    && (cfg!(windows)
                        || Service::probe(&self.service.name).is_ok_and(|s| !s.registered))
                {
                    ok &= self.service.restore(cli, &backup).is_ok();
                } else if self.service.running {
                    ok &= self.service.start(cli).is_ok();
                }
            }
            if legacy {
                ok &= self.legacy.as_ref().unwrap().restore(&backup).is_ok();
            }
            ok &= self.verify().is_ok();
            jobs::restored(ok, stage.path());
            if ok {
                ui::warn(&t!("rollback"));
            } else {
                ui::warn(&format!(
                    "{} {}",
                    t!("rollback_error"),
                    stage.keep().display()
                ));
            }
            return Err(error);
        }
        jobs::committed();
        if package.is_some() {
            links(dir, true);
        }
        #[cfg(windows)]
        if backup.exists() {
            for name in record.files {
                platform::remove(&backup.join(name), dir)?;
            }
        }
        Ok(())
    }
}

// Files in the journal are relative to a single installation root.
struct Journal<'a> {
    dir: &'a Path,
    backup: &'a Path,
    entries: Vec<(PathBuf, bool)>,
}

impl Journal<'_> {
    fn swap(&mut self, relative: &Path, staged: Option<&Path>) -> Result<()> {
        let target = self.dir.join(relative);
        let saved = self.backup.join(relative);
        ensure!(!target.is_symlink(), t!("dir_error"));
        let exists = target.try_exists()?;
        if exists {
            ensure!(target.is_file(), t!("dir_error"));
            fs::create_dir_all(saved.parent().unwrap())?;
            if saved.exists() {
                fs::remove_file(&saved)?;
            }
            // Keep the destination continuously present on Unix. Windows
            // requires moving a running executable aside before replacement.
            if cfg!(unix) && staged.is_some() {
                fs::hard_link(&target, &saved)?;
            } else {
                fs::rename(&target, &saved)?;
            }
        }
        self.entries.push((relative.into(), exists));
        if let Some(file) = staged {
            fs::rename(file, target)?;
        }
        Ok(())
    }
    fn undo(&self) -> bool {
        let mut success = true;
        for (file, exists) in self.entries.iter().rev() {
            let target = self.dir.join(file);
            success &= platform::remove(&target, self.dir).is_ok();
            if *exists {
                success &= fs::rename(self.backup.join(file), target).is_ok();
            }
        }
        success
    }
}

pub fn stamp() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn copy_configs(from: &Path, to: &Path) -> Result<()> {
    if !from.try_exists()? {
        return Ok(());
    }
    fs::create_dir_all(to)?;
    platform::private(to)?;
    for file in fs::read_dir(from)? {
        let file = file?;
        if file.file_type()?.is_file() {
            let dest = to.join(file.file_name());
            fs::copy(file.path(), &dest)?;
            platform::private(&dest)?;
        }
    }
    Ok(())
}

fn links(dir: &Path, create: bool) {
    #[cfg(unix)]
    for name in [CORE, CLI] {
        let target = dir.join(name);
        for base in ["/usr/local/bin", "/usr/sbin"] {
            let link = Path::new(base).join(name);
            let ours = fs::read_link(&link).is_ok_and(|t| t == target);
            if create && base == "/usr/local/bin" && !ours {
                if fs::create_dir_all(base)
                    .and_then(|()| std::os::unix::fs::symlink(&target, &link))
                    .is_err()
                {
                    jobs::note("job_preserve", &link);
                    ui::warn(&format!("{} {}", t!("preserve"), link.display()));
                }
            } else if !create && ours {
                let _ = fs::remove_file(link);
            }
        }
    }
    #[cfg(windows)]
    let _ = (dir, create);
}

fn collect_configs(dir: &Path, folder: &Path, configs: &mut Vec<PathBuf>) -> Result<()> {
    let root = dir.join(folder);
    ensure!(!root.is_symlink(), t!("dir_error"));
    if !root.try_exists()? {
        return Ok(());
    }
    for file in fs::read_dir(root)? {
        let file = file?;
        if file.file_type()?.is_file()
            && file
                .path()
                .extension()
                .is_some_and(|s| s == "toml" || s == "conf")
        {
            configs.push(folder.join(file.file_name()));
        }
    }
    Ok(())
}

// Freeze the complete set of managed paths before review. In particular,
// inactive .conf files and backup contents are not part of Plan::nets.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Manifest {
    files: BTreeMap<PathBuf, [u8; 32]>,
    configs: Vec<PathBuf>,
    empty_folders: Vec<PathBuf>,
}

impl Manifest {
    fn capture(dir: &Path, record: Option<&Record>, files_only: bool) -> Result<Self> {
        let files = record
            .map(|r| r.files.clone())
            .unwrap_or_else(|| vec![CORE.into(), CLI.into(), INSTALLER.into()]);
        let mut configs = vec![];
        let mut empty_folders = vec![];
        if let Some(record) = record {
            for relative in &record.backups {
                let Some(name) = relative.to_str() else {
                    continue;
                };
                let removed = name
                    .strip_prefix("backup/config-removed-")
                    .or_else(|| name.strip_prefix(r"backup\config-removed-"));
                let stamp = removed.or_else(|| name.strip_prefix("backup-"));
                ensure!(
                    stamp.is_some_and(|s| s.parse::<u128>().is_ok()),
                    t!("bad_record")
                );
                let base = dir.join(relative);
                ensure!(!base.is_symlink(), t!("dir_error"));
                if !base.exists() {
                    continue;
                }
                // Only remove known backup files. A user may have stored other
                // data in the same directory after it was created.
                if removed.is_some() {
                    collect_configs(dir, relative, &mut configs)?;
                } else {
                    for sub in ["config", "config-disabled"] {
                        let folder = relative.join(sub);
                        collect_configs(dir, &folder, &mut configs)?;
                        empty_folders.push(folder);
                    }
                    for file in files
                        .iter()
                        .map(String::as_str)
                        .chain([RECORD, "legacy", "service"])
                    {
                        let path = relative.join(file);
                        if dir.join(&path).is_file() {
                            configs.push(path);
                        }
                    }
                }
                empty_folders.push(relative.clone());
            }
        }
        if !files_only {
            for folder in ["config", "config-disabled"] {
                collect_configs(dir, Path::new(folder), &mut configs)?;
            }
        }
        configs.sort();
        let mut hashes = BTreeMap::new();
        for path in configs
            .iter()
            .cloned()
            .chain(files.iter().map(PathBuf::from))
            .chain([PathBuf::from(RECORD)])
        {
            let target = dir.join(&path);
            ensure!(!target.is_symlink(), t!("dir_error"));
            if target.try_exists()? {
                ensure!(target.is_file(), t!("dir_error"));
                let mut digest = Sha256::new();
                std::io::copy(&mut fs::File::open(target)?, &mut digest)?;
                hashes.insert(path, digest.finalize().into());
            }
        }
        Ok(Self {
            files: hashes,
            configs,
            empty_folders,
        })
    }
}

pub fn home_backup() -> Result<PathBuf> {
    let path = jobs::home()
        .context(t!("dir_error"))?
        .join(format!("easytier-config-backup-{}", stamp()));
    fs::create_dir(&path)?;
    platform::private(&path)?;
    Ok(path)
}

impl Installation {
    pub fn uninstall(&self, purge: bool) -> Result<()> {
        self.verify()?;
        let _guard = IgnoreInterrupts::new();
        let dir = &self.dir;
        let service = !self.files_only && self.service.registered;
        let stage = tempfile::Builder::new()
            .prefix(".easytier-installer-")
            .tempdir_in(dir)?;
        platform::private(stage.path())?;
        let mut journal = Journal {
            dir,
            backup: stage.path(),
            entries: vec![],
        };
        let mut files = self
            .record
            .as_ref()
            .map(|r| r.files.clone())
            .unwrap_or_else(|| vec![CORE.into(), CLI.into(), INSTALLER.into()]);
        let configs = self
            .manifest
            .configs
            .iter()
            .filter(|p| purge || p.starts_with("config") || p.starts_with("config-disabled"));
        if !self.files_only && !purge {
            let saved = home_backup()?;
            for folder in ["config", "config-disabled"] {
                copy_configs(&dir.join(folder), &saved.join(folder))?;
            }
            jobs::note("job_backup", &saved);
            ui::info(&format!("{} {}", t!("backup"), saved.display()));
        }
        if service {
            ensure!(
                self.service.belongs(dir)
                    && dir.join(CLI).is_file()
                    && platform::trusted(&dir.join(CLI)),
                t!("external")
            );
            self.service.snapshot(stage.path())?;
        }
        self.verify()?;
        jobs::step("job_uninstall");
        let result = (|| -> Result<()> {
            if service {
                self.service.stop(dir)?;
            }
            if !self.files_only
                && self.takeover
                && let Some(old) = &self.legacy
            {
                old.suspend(stage.path())?;
            }
            for p in configs {
                journal.swap(p, None)?;
            }
            files.push(RECORD.into());
            for file in &files {
                if dir.join(file).exists() {
                    journal.swap(Path::new(file), None)?;
                }
            }
            // Unregister last so a failed move cannot lose an SCM registration.
            if service {
                self.service.uninstall(stage.path())?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            jobs::restore();
            let mut ok = journal.undo();
            if service {
                match Service::probe(&self.service.name) {
                    Ok(s) if !s.registered => ok &= self.service.restore(dir, stage.path()).is_ok(),
                    Ok(s) if self.service.running && !s.running => {
                        ok &= self.service.start(dir).is_ok()
                    }
                    Err(_) => ok = false,
                    _ => {}
                }
            }
            if !self.files_only
                && self.takeover
                && let Some(old) = &self.legacy
            {
                ok &= old.restore(stage.path()).is_ok();
            }
            ok &= self.verify().is_ok();
            jobs::restored(ok, stage.path());
            if !ok {
                ui::warn(&format!(
                    "{} {}",
                    t!("rollback_error"),
                    stage.keep().display()
                ));
            }
            return Err(e);
        }
        jobs::committed();
        #[cfg(windows)]
        if service {
            service::clear_work_dir(&self.service.name, dir)?;
        }
        links(dir, false);
        let mut parked = Vec::new();
        for file in &files {
            if let Some(path) = platform::remove(&stage.path().join(file), dir)? {
                parked.push(path);
            }
        }
        stage.close()?;
        if purge {
            for folder in &self.manifest.empty_folders {
                let _ = fs::remove_dir(dir.join(folder));
            }
            let _ = fs::remove_dir(dir.join("backup"));
        }
        if !self.files_only {
            for folder in ["config", "config-disabled"] {
                let _ = fs::remove_dir(dir.join(folder));
            }
        }
        for item in fs::read_dir(dir)? {
            let item = item?;
            if !parked.contains(&item.path()) {
                jobs::note("job_preserve", &item.path());
                ui::warn(&format!("{} {}", t!("preserve"), item.path().display()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabling_a_network_never_replaces_an_occupied_destination() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        fs::create_dir(dir.join("config"))?;
        let mut moved = Network::parse(
            "HOME.toml".into(),
            false,
            include_str!("default.toml").into(),
        )?;
        let old = [moved.clone()];
        moved.enabled = true;
        let plan = [moved];
        check_destinations(dir, &old, &plan)?;
        let target = dir.join("config/HOME.toml");
        fs::write(dir.join("config/home.toml"), "keep")?;
        if !target.exists() {
            // Case-sensitive filesystem.
            fs::write(&target, "keep")?;
        }
        assert!(check_destinations(dir, &old, &plan).is_err());
        assert_eq!(fs::read_to_string(target)?, "keep");
        check_destinations(dir, &plan, &plan)?;
        Ok(())
    }

    #[test]
    fn uninstall_manifest_includes_inactive_configs_backups_and_exact_record() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let record = Record {
            backups: vec!["backup/config-removed-42".into()],
            ..Default::default()
        };
        fs::create_dir(dir.join("config")).unwrap();
        fs::create_dir_all(dir.join(&record.backups[0])).unwrap();
        fs::write(dir.join(RECORD), "# original").unwrap();
        let capture = || Manifest::capture(dir, Some(&record), false).unwrap();
        let original = capture();
        fs::write(dir.join("config/notes.txt"), "unrelated").unwrap();
        assert!(original == capture());
        fs::write(dir.join(RECORD), "# changed").unwrap();
        assert!(original != capture());

        for name in [
            "config/inactive.conf",
            "backup/config-removed-42/extra.toml",
        ] {
            let before = capture();
            fs::write(dir.join(name), "dhcp = true").unwrap();
            let added = capture();
            assert!(before != added);
            fs::write(dir.join(name), "dhcp = false").unwrap();
            assert!(added != capture());
        }
    }

    #[test]
    fn rollback_restores_replaced_and_removed_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let backup = root.join("backup");
        fs::write(root.join("old"), "old").unwrap();
        fs::write(root.join("keep"), "original").unwrap();
        fs::write(root.join("new"), "new").unwrap();
        let mut journal = Journal {
            dir: root,
            backup: &backup,
            entries: vec![],
        };
        journal.swap(Path::new("old"), None).unwrap();
        journal
            .swap(Path::new("keep"), Some(&root.join("new")))
            .unwrap();
        assert!(
            journal
                .swap(Path::new("missing"), Some(&root.join("absent")))
                .is_err()
        );
        assert!(journal.undo());
        assert_eq!(fs::read_to_string(root.join("old")).unwrap(), "old");
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "original");
        assert!(!root.join("missing").exists());
    }
}
