use super::*;
use std::{
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
        process::CommandExt,
    },
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, INVALID_HANDLE_VALUE,
        LocalFree,
    },
    Security::{Authorization::*, *},
    Storage::FileSystem::{
        CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        JobObjects::IsProcessInJob,
        Pipes::*,
        Threading::{DETACHED_PROCESS, GetCurrentProcess},
    },
};

pub(super) fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
        .join(r"EasyTierInstaller\runs")
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: Both Win32 producers of this descriptor allocate with LocalAlloc.
        unsafe {
            LocalFree(self.0);
        }
    }
}

impl Descriptor {
    fn private() -> Result<Self> {
        let mut sd = null_mut();
        let sddl = wide("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        // SAFETY: NUL-terminated input and a valid descriptor output pointer.
        ensure!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            } != 0,
            t!("dir_error")
        );
        Ok(Self(sd))
    }
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn protected(path: &Path, private: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        t!("dir_error")
    );
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut sd = null_mut();
    // SAFETY: GetNamedSecurityInfo returns owner/ACL pointers into the
    // descriptor. They remain valid until the guard is dropped.
    unsafe {
        ensure!(
            GetNamedSecurityInfoW(
                wide(path).as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd
            ) == 0,
            t!("dir_error")
        );
        let _guard = Descriptor(sd);
        let privileged = |sid| {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        };
        ensure!(
            !owner.is_null() && privileged(owner) && !acl.is_null(),
            t!("dir_error")
        );
        if private {
            for index in 0..(*acl).AceCount {
                let mut ptr = null_mut();
                ensure!(GetAce(acl, index.into(), &mut ptr) != 0, t!("dir_error"));
                // Only the two standard access-allowed ACEs from our SDDL.
                let ace = ptr.cast::<ACCESS_ALLOWED_ACE>();
                ensure!(
                    (*ace).Header.AceType == 0 && privileged((&raw mut (*ace).SidStart).cast()),
                    t!("dir_error")
                );
            }
        }
    }
    Ok(())
}

pub(super) fn check(path: &Path) -> Result<()> {
    let root = root();
    protected(root.parent().unwrap(), false)?;
    protected(&root, true)?;
    if path != root {
        protected(path, true)?;
    }
    Ok(())
}

pub(super) fn prepare() -> Result<()> {
    let root = root();
    let parent = root.parent().unwrap();
    fs::create_dir_all(parent)?;
    protected(parent, false)?;
    let sd = Descriptor::private()?;
    // SAFETY: the path and descriptor outlive the call.
    if unsafe { CreateDirectoryW(wide(&root).as_ptr(), &sd.attributes()) } == 0 {
        ensure!(
            std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32),
            t!("dir_error")
        );
    }
    check(&root)
}

fn in_job() -> Result<bool> {
    let mut result = 0;
    // SAFETY: pseudo handle for the calling process and a valid out pointer.
    ensure!(
        unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut result) } != 0,
        t!("job_rejected")
    );
    Ok(result != 0)
}

// Windows OpenSSH can kill the whole job on disconnect, even if no console
// handles were inherited. In that case the scheduler owns the worker instead.
fn schedule(dir: &Path) -> Result<()> {
    let id = dir.file_name().unwrap();
    let ps = if cfg!(target_pointer_width = "32")
        && std::env::var_os("PROCESSOR_ARCHITEW6432").is_some()
    {
        r"Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    } else {
        r"System32\WindowsPowerShell\v1.0\powershell.exe"
    };
    let ps = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
        .join(ps);
    platform::run(Command::new(ps).args(["-NoProfile","-NonInteractive","-Command",r#"
        $ErrorActionPreference = 'Stop'
        $name = 'EasyTierInstaller-' + $env:ET_TASK
        $action = New-ScheduledTaskAction -Execute $env:ET_EXE -Argument ('--local-executor ' + $env:ET_TASK)
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
        Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null
        Start-ScheduledTask -TaskName $name
        "#]).env("ET_TASK",id).env("ET_EXE",dir.join(platform::INSTALLER)))?;
    Ok(())
}

pub(super) fn cleanup(dir: &Path) {
    if dir.join("scheduled").is_file() {
        let name = format!(
            "EasyTierInstaller-{}",
            dir.file_name().unwrap().to_string_lossy()
        );
        let _ = Command::new("schtasks.exe")
            .args(["/delete", "/tn", &name, "/f"])
            .output();
    }
}

fn pipe_name(dir: &Path) -> String {
    format!(
        r"\\.\pipe\EasyTierInstaller-{}",
        dir.file_name().unwrap().to_string_lossy()
    )
}

pub(super) fn launch(dir: &Path, mut command: Command) -> Result<File> {
    let sd = Descriptor::private()?;
    // SAFETY: only elevated local clients are granted access. The returned
    // handle is uniquely owned and transferred to File once.
    let pipe = unsafe {
        let handle = CreateNamedPipeW(
            wide(pipe_name(dir)).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
            1,
            65536,
            1024,
            0,
            &sd.attributes(),
        );
        ensure!(handle != INVALID_HANDLE_VALUE, t!("job_rejected"));
        File::from_raw_handle(handle)
    };
    fs::write(dir.join("parent"), std::process::id().to_le_bytes())?;
    if in_job()? {
        File::create_new(dir.join("scheduled"))?;
        schedule(dir)?;
    } else {
        command.creation_flags(DETACHED_PROCESS).spawn()?;
    }
    let start = Instant::now();
    loop {
        // SAFETY: the server handle is synchronous and open for this loop.
        let ready = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) };
        if ready != 0 {
            // A nonblocking pipe can report "listening" as success.
            // Wait for the connected state before sending the request.
            ensure!(start.elapsed() < TIMEOUT, t!("job_rejected"));
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        match std::io::Error::last_os_error()
            .raw_os_error()
            .map(|v| v as u32)
        {
            Some(ERROR_PIPE_CONNECTED) => break,
            Some(ERROR_PIPE_LISTENING) if start.elapsed() < TIMEOUT => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => bail!(t!("job_rejected")),
        }
    }
    // SAFETY: switch from polling for a client to normal blocking byte I/O.
    ensure!(
        unsafe { SetNamedPipeHandleState(pipe.as_raw_handle(), &PIPE_WAIT, null(), null()) } != 0,
        t!("job_rejected")
    );
    Ok(pipe)
}

pub(super) fn connect(dir: &Path) -> Result<File> {
    ensure!(
        dir.join("scheduled").is_file() || !in_job()?,
        t!("job_rejected")
    );
    let pipe = File::options()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(pipe_name(dir))?;
    let mut server = 0;
    // SAFETY: the connected pipe and PID output pointer are valid.
    ensure!(
        unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } != 0
            && fs::read(dir.join("parent"))? == server.to_le_bytes(),
        t!("job_rejected")
    );
    Ok(pipe)
}
