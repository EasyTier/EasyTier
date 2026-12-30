use super::*;
use std::os::unix::{
    fs::{DirBuilderExt, MetadataExt},
    net::{UnixListener, UnixStream},
    process::CommandExt,
};

pub(super) fn root() -> PathBuf {
    match std::env::consts::OS {
        "freebsd" => "/var/db/easytier-installer/runs",
        "macos" => "/Library/Application Support/EasyTierInstaller/runs",
        _ => "/var/lib/easytier-installer/runs",
    }
    .into()
}

pub(super) fn check(path: &Path) -> Result<()> {
    // /Library/Application Support on macOS permits the admin group.
    // Both installer-owned descendants must remain root-only.
    let root = root();
    for dir in [root.parent().unwrap(), root.as_path(), path] {
        let meta = fs::symlink_metadata(dir)?;
        ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
            t!("dir_error")
        );
    }
    Ok(())
}

pub(super) fn prepare() -> Result<()> {
    let root = root();
    for dir in [root.parent().unwrap(), root.as_path()] {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(dir)?;
                ensure!(
                    meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
                    t!("dir_error")
                );
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn authorize(stream: UnixStream) -> Result<UnixStream> {
    #[cfg(target_os = "linux")]
    // SAFETY: SO_PEERCRED writes to a valid ucred buffer of the indicated size.
    unsafe {
        use std::os::fd::AsRawFd;
        let mut cred = std::mem::zeroed::<libc::ucred>();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        ensure!(
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len
            ) == 0
                && cred.uid == 0,
            t!("job_rejected")
        );
    }
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    // SAFETY: both output pointers are valid and the socket is connected.
    unsafe {
        use std::os::fd::AsRawFd;
        let mut uid = 0;
        let mut gid = 0;
        ensure!(
            libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == 0,
            t!("job_rejected")
        );
    }
    // BSD accept inherits O_NONBLOCK from the polling listener.
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

pub(super) fn launch(dir: &Path, mut command: Command) -> Result<UnixStream> {
    let path = dir.join("ipc");
    let listener = UnixListener::bind(&path)?;
    listener.set_nonblocking(true)?;
    let systemd = service::init() == "systemd";
    if systemd {
        // A transient system service is independent of the login scope.
        let mut run = Command::new("systemd-run");
        run.args([
            "--quiet",
            "--collect",
            "--no-ask-password",
            "--property=StandardOutput=null",
            "--property=StandardError=null",
            "--",
        ])
        .arg(command.get_program())
        .args(command.get_args())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        ensure!(run.status()?.success(), t!("job_rejected"));
    } else {
        // Include descriptors inherited from the caller, such as SSH pipes.
        // Compute the limit now because pre_exec is restricted to signal-safe calls.
        // SAFETY: sysconf returns the caller's descriptor limit.
        let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        ensure!(limit > 0, t!("job_rejected"));
        // SAFETY: setsid and fcntl are async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                for fd in 3..limit as i32 {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = fs::remove_file(path);
                return authorize(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT => {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => bail!(t!("job_rejected")),
        }
    }
}
pub(super) fn connect(dir: &Path) -> Result<UnixStream> {
    authorize(UnixStream::connect(dir.join("ipc"))?)
}
