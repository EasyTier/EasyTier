//! Replaces the running core with a newer release when the config server asks.
//!
//! The device owner has to opt in: the connection to the config server is not
//! authenticated, and releases are not signed. In `download` mode the worst a
//! hostile config server can do is move the device to a newer official release.
//! In `full` mode it can run any program on the device.

mod environment;
mod install;
mod package;
mod restart;

use std::{
    ffi::OsString,
    fmt,
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::ensure;
use easytier_core::management::{UpdateControl, UpdatePackageReader};
use easytier_proto::{
    api::update::{GetUpdateStatusResponse, PackageSource, StartUpdateRequest, UpdateState},
    web::{RemoteUpdateSupport, remote_update_support::Blocker},
};
use tokio::{sync::oneshot, task::spawn_blocking};
use tokio_util::task::AbortOnDropHandle;

use crate::common::log;

pub use package::MAX_PACKAGE_SIZE;
pub use restart::PendingRestart;

/// Release package that contains this build. Empty if none is published.
const RELEASE_ARTIFACT: &str = env!("EASYTIER_RELEASE_ARTIFACT");
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Lets the config server read the final status before the session ends.
const RESTART_DELAY: Duration = Duration::from_secs(3);

/// How far the device trusts the config server with updates.
#[derive(clap::ValueEnum, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RemoteUpdateMode {
    #[default]
    Disabled,
    /// Download official releases only.
    Download,
    /// Also accept packages that the config server delivers.
    Full,
}

/// A released version, always "major.minor.patch".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseVersion(u32, u32, u32);

impl ReleaseVersion {
    /// Reads the release out of a build version such as "2.7.2-d2b7731a".
    pub fn of_build(version: &str) -> anyhow::Result<Self> {
        version.split('-').next().unwrap_or_default().parse()
    }

    /// Name of the release zip, which also names the directory inside it.
    pub fn package_name(&self, artifact: &str) -> String {
        format!("easytier-{artifact}-v{self}.zip")
    }
}

impl FromStr for ReleaseVersion {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let mut parts = input.split('.').map(str::parse);
        if let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            let version = Self(major, minor, patch);
            // The version ends up in URLs and file names, so accept one spelling.
            if version.to_string() == input {
                return Ok(version);
            }
        }
        anyhow::bail!("invalid release version {input:?}")
    }
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.0, self.1, self.2)
    }
}

pub struct RemoteUpdateOptions {
    pub mode: RemoteUpdateMode,
    /// The configuration was piped in and cannot be read a second time.
    pub config_from_stdin: bool,
    /// Set when the Windows service manager started this process.
    pub service_name: Option<OsString>,
}

/// The program to replace, as it was when this process started.
#[derive(Debug, Clone)]
struct Program {
    path: PathBuf,
    args: Vec<OsString>,
}

/// The file to replace, even if a link to it was started. Without a path there is
/// no directory to write to, which rules out updates and nothing else.
fn program_path() -> PathBuf {
    let path = std::env::current_exe().unwrap_or_default();
    // Windows would answer with a verbatim path, which few programs understand.
    if cfg!(unix) {
        path.canonicalize().unwrap_or(path)
    } else {
        path
    }
}

struct Shared {
    program: Program,
    status: Mutex<GetUpdateStatusResponse>,
    restart: Mutex<Option<oneshot::Sender<PendingRestart>>>,
}

pub struct RemoteUpdater {
    support: RemoteUpdateSupport,
    shared: Arc<Shared>,
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl RemoteUpdater {
    /// The receiver resolves once an update is installed. The caller then stops
    /// everything and runs the [`PendingRestart`].
    pub fn new(options: RemoteUpdateOptions) -> (Self, oneshot::Receiver<PendingRestart>) {
        let program = Program {
            path: program_path(),
            args: std::env::args_os().skip(1).collect(),
        };
        let blocker = if options.mode == RemoteUpdateMode::Disabled {
            Blocker::Disabled
        } else {
            environment::find_blocker(&program.path, &options)
        };
        if !matches!(blocker, Blocker::None | Blocker::Disabled) {
            log::warn!(?blocker, "remote update is enabled but not possible here");
        }
        let possible = blocker == Blocker::None;
        let support = RemoteUpdateSupport {
            artifact: RELEASE_ARTIFACT.to_owned(),
            allow_download: possible,
            allow_delivery: possible && options.mode == RemoteUpdateMode::Full,
            blocker: blocker.into(),
        };
        Self::with_program(program, support)
    }

    fn with_program(
        program: Program,
        support: RemoteUpdateSupport,
    ) -> (Self, oneshot::Receiver<PendingRestart>) {
        let (restart, restart_requested) = oneshot::channel();
        let updater = Self {
            support,
            shared: Arc::new(Shared {
                program,
                status: Mutex::default(),
                restart: Mutex::new(Some(restart)),
            }),
            task: Mutex::default(),
        };
        (updater, restart_requested)
    }

    fn check_request(&self, request: &StartUpdateRequest) -> anyhow::Result<package::Expected> {
        let blocker = self.support.blocker();
        ensure!(
            blocker == Blocker::None,
            "remote update is not available on this device: {}",
            blocker.as_str_name()
        );
        ensure!(!request.update_id.is_empty(), "missing update id");
        ensure!(
            match PackageSource::try_from(request.source)? {
                PackageSource::Release => self.support.allow_download,
                PackageSource::ConfigServer => self.support.allow_delivery,
            },
            "this device does not accept updates from that source"
        );
        let version: ReleaseVersion = request.version.parse()?;
        ensure!(
            version > CURRENT_VERSION.parse()?,
            "version {version} is not newer than the running {CURRENT_VERSION}"
        );
        package::Expected::new(version, request.package_size, &request.package_sha256)
    }
}

impl UpdateControl for RemoteUpdater {
    fn support(&self) -> RemoteUpdateSupport {
        self.support.clone()
    }

    fn start(
        &self,
        request: StartUpdateRequest,
        package: Arc<dyn UpdatePackageReader>,
    ) -> anyhow::Result<()> {
        let mut status = self.shared.status.lock().unwrap();
        // The config server repeats a request when it did not get the answer.
        if !request.update_id.is_empty() && status.update_id == request.update_id {
            return Ok(());
        }
        ensure!(
            matches!(status.state(), UpdateState::Idle | UpdateState::Failed),
            "another update is in progress"
        );
        let expected = self.check_request(&request)?;
        *status = GetUpdateStatusResponse {
            update_id: request.update_id.clone(),
            version: request.version.clone(),
            state: UpdateState::Downloading.into(),
            total_bytes: request.package_size,
            ..Default::default()
        };
        drop(status);

        log::warn!(
            version = %expected.version,
            source = request.source().as_str_name(),
            "config server requested an update"
        );
        let artifact = self.support.artifact.clone();
        let shared = self.shared.clone();
        let task = tokio::spawn(async move {
            match shared.update(&artifact, request, expected, package).await {
                Ok(restart) => {
                    tokio::time::sleep(RESTART_DELAY).await;
                    if let Some(sender) = shared.restart.lock().unwrap().take() {
                        let _ = sender.send(restart);
                    }
                }
                Err(error) => {
                    log::error!(error = %format_args!("{error:#}"), "update failed");
                    let mut status = shared.status.lock().unwrap();
                    status.error = format!("{error:#}");
                    status.set_state(UpdateState::Failed);
                }
            }
        });
        *self.task.lock().unwrap() = Some(AbortOnDropHandle::new(task));
        Ok(())
    }

    fn status(&self) -> GetUpdateStatusResponse {
        self.shared.status.lock().unwrap().clone()
    }
}

impl Shared {
    async fn update(
        &self,
        artifact: &str,
        request: StartUpdateRequest,
        expected: package::Expected,
        reader: Arc<dyn UpdatePackageReader>,
    ) -> anyhow::Result<PendingRestart> {
        let version = expected.version;
        let staging = install::create_staging_dir(&self.program.path)?;
        let zip = staging.path().join("package.zip");
        let progress = |received| self.status.lock().unwrap().received_bytes = received;
        match request.source() {
            PackageSource::Release => {
                package::download_release(&expected, artifact, &zip, progress).await?
            }
            PackageSource::ConfigServer => {
                package::pull(&expected, &request.update_id, reader, &zip, progress).await?
            }
        }

        self.set_state(UpdateState::Installing);
        let program = self.program.path.clone();
        let directory = format!("easytier-{artifact}");
        let (staging, staged) = spawn_blocking(move || {
            let staged = install::extract(&zip, &directory, staging.path(), &program)?;
            anyhow::Ok((staging, staged))
        })
        .await??;
        install::check_program(staged.program(), version, &self.program.args).await?;
        let installed = spawn_blocking(move || {
            let installed = staged.install(CURRENT_VERSION);
            drop(staging);
            installed
        })
        .await??;

        log::warn!(%version, "update installed, restarting");
        self.set_state(UpdateState::Restarting);
        Ok(PendingRestart::new(self.program.clone(), installed))
    }

    fn set_state(&self, state: UpdateState) {
        self.status.lock().unwrap().set_state(state);
    }
}

#[cfg(test)]
mod tests;
