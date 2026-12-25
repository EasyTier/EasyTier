//! Starts the new program in place of the running one.

use std::process::ExitCode;

use super::{Program, install::Installed};
use crate::common::log;

/// An installed update that takes effect with the next start.
pub struct PendingRestart {
    program: Program,
    installed: Installed,
}

impl PendingRestart {
    pub(super) fn new(program: Program, installed: Installed) -> Self {
        Self { program, installed }
    }

    /// Runs the new program with the same arguments. Everything this process
    /// holds, such as sockets and network devices, must have been released.
    ///
    /// Returns only if there is nothing left to run.
    #[cfg(unix)]
    pub async fn run(self) -> ExitCode {
        // Keeping the process id means that no service manager gets involved.
        let error = self.replace_process();
        log::error!(%error, "failed to start the new version, going back to the old one");
        self.installed.roll_back();
        let error = self.replace_process();
        log::error!(%error, "failed to start the old version");
        ExitCode::FAILURE
    }

    #[cfg(unix)]
    fn replace_process(&self) -> std::io::Error {
        use std::os::unix::process::CommandExt as _;

        close_descriptors_on_exec();
        std::process::Command::new(&self.program.path)
            .args(&self.program.args)
            .exec()
    }

    /// Runs the new program with the same arguments. Everything this process
    /// holds, such as sockets and network devices, must have been released.
    ///
    /// Windows cannot replace a process, so this one waits for the new one and
    /// passes on its exit code. Whoever started it notices no difference.
    #[cfg(windows)]
    pub async fn run(self) -> ExitCode {
        if std::env::var_os(SUPERVISED_ENV).is_some() {
            return ExitCode::from(RESTART_EXIT_CODE);
        }
        let mut child = match self.spawn() {
            Ok(child) => child,
            Err(error) => {
                log::error!(%error, "failed to start the new version, going back to the old one");
                self.installed.roll_back();
                match self.spawn() {
                    Ok(child) => child,
                    Err(error) => {
                        log::error!(%error, "failed to start the old version");
                        return ExitCode::FAILURE;
                    }
                }
            }
        };
        loop {
            // The console sends Ctrl-C to both processes. Let the child decide.
            let status = tokio::select! {
                status = child.wait() => status,
                _ = tokio::signal::ctrl_c() => continue,
            };
            let code = status.ok().and_then(|status| status.code()).unwrap_or(1);
            if code != i32::from(RESTART_EXIT_CODE) {
                std::process::exit(code);
            }
            child = match self.spawn() {
                Ok(child) => child,
                Err(error) => {
                    log::error!(%error, "failed to start the new version");
                    return ExitCode::FAILURE;
                }
            };
        }
    }

    #[cfg(windows)]
    fn spawn(&self) -> std::io::Result<tokio::process::Child> {
        let child = tokio::process::Command::new(&self.program.path)
            .args(&self.program.args)
            .env(SUPERVISED_ENV, "1")
            .spawn()?;
        if let Err(error) = kill_with_this_process(&child) {
            log::warn!(%error, "the new process may outlive this one");
        }
        Ok(child)
    }
}

/// Tells an updated core that its parent will start the next version for it.
#[cfg(windows)]
const SUPERVISED_ENV: &str = "EASYTIER_UPDATE_SUPERVISED";
#[cfg(windows)]
const RESTART_EXIT_CODE: u8 = 117;

/// The standard library opens files this way, but other libraries may not.
#[cfg(unix)]
fn close_descriptors_on_exec() {
    use nix::libc::{F_GETFD, F_SETFD, FD_CLOEXEC, fcntl};

    let directory = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let descriptors: Vec<i32> = match std::fs::read_dir(directory) {
        Ok(entries) => entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect(),
        Err(_) => (0..1024).collect(),
    };
    for descriptor in descriptors.into_iter().filter(|descriptor| *descriptor > 2) {
        unsafe {
            let flags = fcntl(descriptor, F_GETFD);
            if flags >= 0 {
                fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC);
            }
        }
    }
}

/// Stopping this process, for example from the task manager, must stop the core.
#[cfg(windows)]
fn kill_with_this_process(child: &tokio::process::Child) -> windows::core::Result<()> {
    use windows::Win32::{
        Foundation::HANDLE,
        System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
    };

    let Some(process) = child.raw_handle() else {
        return Ok(());
    };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        // Left open on purpose: the job ends when the system closes the handle.
        let job = CreateJobObjectW(None, None)?;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )?;
        AssignProcessToJobObject(job, HANDLE(process))
    }
}
