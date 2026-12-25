//! Swaps the installed files for those of a verified package.

use std::{
    env::consts::EXE_SUFFIX,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read as _},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, ensure};
use tempfile::TempDir;
use zip::ZipArchive;

use super::ReleaseVersion;
use crate::common::log;

const STAGING_PREFIX: &str = ".easytier-update-";
/// Left behind only when an update was interrupted by a crash or power loss.
const STALE_STAGING_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Creates a directory next to the program, so that moving files is atomic.
pub(super) fn create_staging_dir(program: &Path) -> anyhow::Result<TempDir> {
    let directory = program.parent().context("the program has no directory")?;
    remove_stale_staging_dirs(directory);
    tempfile::Builder::new()
        .prefix(STAGING_PREFIX)
        .tempdir_in(directory)
        .with_context(|| format!("cannot write to {}", directory.display()))
}

fn remove_stale_staging_dirs(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let stale = entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
            && entry.metadata().is_ok_and(|metadata| {
                metadata.is_dir()
                    && metadata.modified().is_ok_and(|modified| {
                        SystemTime::now()
                            .duration_since(modified)
                            .is_ok_and(|age| age > STALE_STAGING_AGE)
                    })
            });
        if stale {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

struct StagedFile {
    staged: PathBuf,
    target: PathBuf,
}

/// Extracted files that are ready to replace the installed ones.
pub(super) struct Staged {
    program: StagedFile,
    companions: Vec<StagedFile>,
}

/// Extracts the core and whatever is installed along with it. The package also
/// holds easytier-web, which is a service of its own and is left alone.
pub(super) fn extract(
    package: &Path,
    directory: &str,
    staging: &Path,
    program: &Path,
) -> anyhow::Result<Staged> {
    let mut archive = ZipArchive::new(File::open(package)?).context("invalid package")?;
    let install_dir = program.parent().context("the program has no directory")?;
    let core = format!("easytier-core{EXE_SUFFIX}");
    let cli = format!("easytier-cli{EXE_SUFFIX}");

    let names: Vec<String> = archive
        .file_names()
        .filter_map(|path| path.strip_prefix(directory)?.strip_prefix('/'))
        .filter(|name| {
            *name == cli && is_regular_file(&install_dir.join(name)) || is_windows_library(name)
        })
        .map(str::to_owned)
        .collect();
    let mut companions = Vec::new();
    for name in names {
        let staged = staging.join(&name);
        extract_file(&mut archive, &format!("{directory}/{name}"), &staged)?;
        companions.push(StagedFile {
            staged,
            target: install_dir.join(name),
        });
    }

    let staged = staging.join(&core);
    extract_file(&mut archive, &format!("{directory}/{core}"), &staged)?;
    drop(archive);
    // Only needed for its contents, which may matter on a small disk.
    let _ = fs::remove_file(package);
    Ok(Staged {
        program: StagedFile {
            staged,
            target: program.to_owned(),
        },
        companions,
    })
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// Windows builds load these from the directory of the program.
fn is_windows_library(name: &str) -> bool {
    cfg!(windows)
        && !name.contains(['/', '\\', ':'])
        && [".dll", ".sys"].iter().any(|suffix| name.ends_with(suffix))
}

fn extract_file(archive: &mut ZipArchive<File>, name: &str, path: &Path) -> anyhow::Result<()> {
    let mut entry = archive
        .by_name(name)
        .with_context(|| format!("the package has no {name}"))?;
    let mut file = File::create_new(path)?;
    let written = io::copy(&mut entry.by_ref().take(MAX_FILE_SIZE + 1), &mut file)
        .with_context(|| format!("failed to extract {name}"))?;
    ensure!(written <= MAX_FILE_SIZE, "{name} is too large");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    file.sync_all()?;
    Ok(())
}

/// Runs the new program without starting it for real. This catches builds that
/// do not run here, and options that the new version no longer understands.
pub(super) async fn check_program(
    program: &Path,
    version: ReleaseVersion,
    args: &[OsString],
) -> anyhow::Result<()> {
    let output = run(program, &["--version".into()])
        .await
        .context("the new version does not run on this device")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let reported = stdout.split_whitespace().last().unwrap_or_default();
    ensure!(
        output.status.success()
            && ReleaseVersion::of_build(reported).is_ok_and(|reported| reported == version),
        "the package does not contain version {version}: {}",
        describe(&output)
    );

    // Generating completions parses the whole command line and then exits.
    let mut args = args.to_vec();
    args.extend(["--gen-autocomplete".into(), "bash".into()]);
    let output = run(program, &args).await?;
    ensure!(
        output.status.success(),
        "version {version} does not accept the current options: {}",
        describe(&output)
    );
    Ok(())
}

async fn run(program: &Path, args: &[OsString]) -> anyhow::Result<Output> {
    let output = async {
        loop {
            let output = tokio::process::Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output()
                .await;
            match output {
                // A process forked elsewhere while the file was being written
                // keeps it open until it runs its own program.
                Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                output => return output,
            }
        }
    };
    Ok(tokio::time::timeout(CHECK_TIMEOUT, output).await??)
}

fn describe(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message: String = stderr.trim().chars().take(500).collect();
    format!("{} {message}", output.status)
}

impl Staged {
    pub(super) fn program(&self) -> &Path {
        &self.program.staged
    }

    /// Replaces the installed files, or leaves all of them as they were.
    pub(super) fn install(self, current_version: &str) -> anyhow::Result<Installed> {
        let mut installed = Installed::default();
        // The program goes last. Until then a restart still runs the old one.
        for file in self.companions.iter().chain([&self.program]) {
            if same_content(&file.staged, &file.target) {
                continue;
            }
            if let Err(error) = installed.replace(file, &self.program.target, current_version) {
                installed.roll_back();
                return Err(error)
                    .with_context(|| format!("failed to replace {}", file.target.display()));
            }
        }
        for file in &installed.0 {
            remove_older_backups(file, current_version);
        }
        Ok(installed)
    }
}

fn same_content(left: &Path, right: &Path) -> bool {
    let size = |path| fs::metadata(path).map(|metadata| metadata.len()).ok();
    size(left) == size(right)
        && matches!((fs::read(left), fs::read(right)), (Ok(left), Ok(right)) if left == right)
}

struct InstalledFile {
    target: PathBuf,
    /// Unset if the file is new.
    backup: Option<PathBuf>,
}

/// Replaced files and their backups.
#[derive(Default)]
pub(super) struct Installed(Vec<InstalledFile>);

impl Installed {
    fn replace(
        &mut self,
        file: &StagedFile,
        program: &Path,
        current_version: &str,
    ) -> io::Result<()> {
        let StagedFile { staged, target } = file;
        let exists = target.exists();
        copy_ownership(if exists { target } else { program }, staged)?;
        let backup = exists.then(|| backup_path(target, current_version));
        if let Some(backup) = &backup {
            match fs::remove_file(backup) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            // A second link leaves the program in place at every moment. Windows
            // cannot replace a running program, but it can rename one.
            if !cfg!(unix) || fs::hard_link(target, backup).is_err() {
                fs::rename(target, backup)?;
            }
        }
        self.0.push(InstalledFile {
            target: target.clone(),
            backup,
        });
        fs::rename(staged, target)?;
        #[cfg(unix)]
        if let Some(directory) = target.parent() {
            File::open(directory)?.sync_all()?;
        }
        Ok(())
    }

    pub(super) fn roll_back(&self) {
        for file in self.0.iter().rev() {
            let result = match &file.backup {
                Some(backup) => fs::rename(backup, &file.target),
                None => fs::remove_file(&file.target),
            };
            if let Err(error) = result {
                log::error!(%error, file = %file.target.display(), "failed to restore file");
            }
        }
    }
}

#[cfg(unix)]
fn copy_ownership(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, chown};

    let (from, current) = (fs::metadata(from)?, fs::metadata(to)?);
    if (from.uid(), from.gid()) != (current.uid(), current.gid()) {
        chown(to, Some(from.uid()), Some(from.gid()))?;
    }
    // Last, because changing the owner may clear some mode bits.
    fs::set_permissions(to, from.permissions())
}

#[cfg(not(unix))]
fn copy_ownership(_: &Path, _: &Path) -> io::Result<()> {
    Ok(())
}

fn backup_path(target: &Path, version: &str) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{version}.bak"));
    target.with_file_name(name)
}

/// Keeps one backup per file. A backup that is still running stays as well.
fn remove_older_backups(file: &InstalledFile, current_version: &str) {
    let (Some(directory), Some(name)) = (
        file.target.parent(),
        file.target.file_name().and_then(OsStr::to_str),
    ) else {
        return;
    };
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let entry_name = entry.file_name();
        let version = entry_name
            .to_str()
            .and_then(|entry| entry.strip_prefix(name)?.strip_prefix('.'))
            .and_then(|entry| entry.strip_suffix(".bak"));
        if version.is_some_and(|version| {
            version != current_version && version.parse::<ReleaseVersion>().is_ok()
        }) {
            let _ = fs::remove_file(entry.path());
        }
    }
}
