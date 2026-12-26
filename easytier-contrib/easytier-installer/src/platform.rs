use anyhow::{Context, Result, ensure};
use rust_i18n::t;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub const CORE: &str = if cfg!(windows) {
    "easytier-core.exe"
} else {
    "easytier-core"
};
pub const CLI: &str = if cfg!(windows) {
    "easytier-cli.exe"
} else {
    "easytier-cli"
};
pub const INSTALLER: &str = if cfg!(windows) {
    "easytier-installer.exe"
} else {
    "easytier-installer"
};
pub const RECORD: &str = "installer.toml";

pub fn default_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("ProgramW6432")
            .or_else(|| std::env::var_os("ProgramFiles"))
            .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
            .join("EasyTier")
    } else {
        "/opt/easytier".into()
    }
}

// Elevated processes must not execute files from writable installation trees.
pub fn trusted(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(path) = path.canonicalize() else {
            return false;
        };
        path.ancestors().all(|p| {
            p.metadata().is_ok_and(|m| {
                m.uid() == 0 && (m.mode() & 0o022 == 0 || p != path && m.mode() & 0o1000 != 0)
            })
        })
    }
    #[cfg(windows)]
    {
        !path.is_symlink()
    }
}

pub fn check_dir(dir: &Path) -> Result<u64> {
    ensure!(
        dir.is_absolute()
            && dir.parent().is_some()
            && !dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        t!("dir_error")
    );
    #[cfg(unix)]
    ensure!(
        dir.to_string_lossy()
            .chars()
            .all(|c| c.is_alphanumeric() || "/-_.".contains(c)),
        t!("dir_error")
    );
    let base = dir
        .ancestors()
        .find(|p| p.exists())
        .context(t!("dir_error"))?;
    for path in [
        dir.to_owned(),
        dir.join("config"),
        dir.join("config-disabled"),
        dir.join(RECORD),
        dir.join("backup"),
    ] {
        ensure!(
            !path.is_symlink() && (!path.exists() || trusted(&path)),
            t!("dir_error")
        );
    }
    let free = fs2::available_space(base)?;
    ensure!(
        free >= 200 * 1024 * 1024 && tempfile::tempfile_in(base).is_ok(),
        t!("disk")
    );
    Ok(free)
}

pub fn lock(dir: &Path) -> Result<fs::File> {
    fs::create_dir_all(dir)?;
    ensure!(trusted(dir), t!("dir_error"));
    // Keep the lock inode outside the tree removed during uninstall. A new
    // installer must contend with openers of the old lock even after rmdir.
    let canonical = dir.canonicalize()?;
    #[cfg(any(windows, target_os = "macos"))]
    let canonical = PathBuf::from(canonical.to_string_lossy().to_lowercase());
    let hash = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    exclusive(&lock_root()?.join(format!("directory-{hash:x}.lck")))
}

// Different installation roots may still own the same system-wide service.
// Never unlink a shared lock file while an opener can hold its inode.
#[cfg(target_os = "macos")]
use crate::jobs::lock_root;

#[cfg(not(target_os = "macos"))]
fn lock_root() -> Result<PathBuf> {
    let root = if cfg!(windows) {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
            .join("EasyTierInstaller")
    } else {
        PathBuf::from("/var/run/easytier-installer")
    };
    fs::create_dir_all(&root)?;
    ensure!(trusted(&root), t!("dir_error"));
    Ok(root)
}

pub fn service_lock(name: &str) -> Result<fs::File> {
    let root = lock_root()?;
    let key = if cfg!(windows) {
        name.to_ascii_lowercase()
    } else if cfg!(target_os = "freebsd") {
        name.replace('-', "_")
    } else {
        name.to_owned()
    };
    exclusive(&root.join(format!("{key}.lock")))
}

fn exclusive(path: &Path) -> Result<fs::File> {
    ensure!(!path.is_symlink(), t!("dir_error"));
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    lock.try_lock().context(t!("locked"))?;
    Ok(lock)
}

pub fn run(cmd: &mut Command) -> Result<String> {
    if crate::live::sampling() {
        return crate::live::output(cmd).context(t!("service_error"));
    }
    let out = cmd.output().context(t!("service_error"))?;
    ensure!(
        out.status.success(),
        "{} ({}: {})",
        t!("service_error"),
        cmd.get_program().to_string_lossy(),
        out.status
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub fn private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if path.is_dir() { 0o700 } else { 0o600 }),
        )?;
    }
    #[cfg(windows)]
    {
        let grants = if path.is_dir() {
            ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]
        } else {
            ["*S-1-5-18:F", "*S-1-5-32-544:F"]
        };
        run(Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .args(grants))?;
    }
    Ok(())
}

pub fn write(path: &Path, text: &str) -> Result<()> {
    let temp = tempfile::NamedTempFile::new_in(path.parent().context(t!("dir_error"))?)?;
    private(temp.path())?;
    fs::write(temp.path(), text)?;
    temp.persist(path)?;
    Ok(())
}

pub fn remove(path: &Path, _root: &Path) -> Result<Option<PathBuf>> {
    match fs::remove_file(path) {
        Ok(()) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        #[cfg(windows)]
        Err(_) => {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
            };
            // Never queue a reusable installation path for deletion.
            let parked = _root.join(format!(".delete-{}", uuid::Uuid::new_v4()));
            fs::rename(path, &parked)?;
            let wide: Vec<u16> = parked.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: the buffer is NUL-terminated and remains alive through this call.
            if unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }
                == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            crate::jobs::note("job_reboot", &parked);
            crate::ui::warn(&t!("reboot"));
            Ok(Some(parked))
        }
        #[cfg(unix)]
        Err(e) => Err(e.into()),
    }
}

pub struct IgnoreInterrupts {
    #[cfg(unix)]
    previous: [libc::sighandler_t; 2],
}
impl IgnoreInterrupts {
    pub fn new() -> Self {
        #[cfg(unix)]
        // SAFETY: these dispositions use no user-defined signal handler.
        unsafe {
            Self {
                previous: [
                    libc::signal(libc::SIGINT, libc::SIG_IGN),
                    libc::signal(libc::SIGHUP, libc::SIG_IGN),
                ],
            }
        }
        #[cfg(windows)]
        // SAFETY: registered until Drop, the handler has static lifetime.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore), 1);
            Self {}
        }
    }
}
#[cfg(windows)]
unsafe extern "system" fn ignore(_: u32) -> i32 {
    1
}
impl Drop for IgnoreInterrupts {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: restore the exact dispositions saved above.
        unsafe {
            libc::signal(libc::SIGINT, self.previous[0]);
            libc::signal(libc::SIGHUP, self.previous[1]);
        }
        #[cfg(windows)]
        // SAFETY: same handler as at registration.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore), 0);
        }
    }
}
