#[cfg(windows)]
pub use imp::quote;
pub use imp::{is_elevated, run_elevated};

#[cfg(unix)]
mod imp {
    use std::{
        path::Path,
        process::{Command, ExitCode},
    };

    use anyhow::{Context as _, bail};

    pub fn is_elevated() -> bool {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    pub fn run_elevated(exe: &Path, args: Vec<String>) -> anyhow::Result<ExitCode> {
        for tool in ["sudo", "doas"] {
            match Command::new(tool).arg(exe).args(&args).status() {
                Ok(status) => {
                    let code = status.code().and_then(|code| u8::try_from(code).ok());
                    return Ok(code.map_or(ExitCode::FAILURE, ExitCode::from));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("failed to run {tool}"));
                }
            }
        }
        bail!("root privileges are required; run this command as root")
    }
}

#[cfg(windows)]
mod imp {
    use std::{os::windows::ffi::OsStrExt as _, path::Path, process::ExitCode};

    use anyhow::{Context as _, ensure};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{
            GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
        },
        UI::{
            Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    };

    use crate::ui;

    pub fn is_elevated() -> bool {
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        // SAFETY: the token is open while it is queried, and the buffer matches
        // the size passed along with it.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut size = 0;
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut size,
            );
            CloseHandle(token);
        }
        elevation.TokenIsElevated != 0
    }

    pub fn run_elevated(exe: &Path, mut args: Vec<String>) -> anyhow::Result<ExitCode> {
        ui::info(&rust_i18n::t!("uac"));
        // The elevated process gets a window of its own, which would close
        // before anyone could read the result.
        args.insert(0, "--elevated".to_owned());
        let parameters: Vec<String> = args.iter().map(|arg| quote(arg)).collect();

        let wide = |text: &std::ffi::OsStr| -> Vec<u16> { text.encode_wide().chain([0]).collect() };
        let verb = wide("runas".as_ref());
        let file = wide(exe.as_os_str());
        let parameters = wide(parameters.join(" ").as_ref());
        let directory = wide(std::env::current_dir()?.as_os_str());

        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: parameters.as_ptr(),
            lpDirectory: directory.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };

        let mut code = 1;
        // SAFETY: the strings outlive the call, and the process handle is valid
        // until it is closed here.
        unsafe {
            if ShellExecuteExW(&mut info) == 0 {
                return Err(std::io::Error::last_os_error())
                    .context("administrator rights are required");
            }
            ensure!(
                !info.hProcess.is_null(),
                "failed to start the installer as administrator"
            );
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
        }
        Ok(u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from))
    }

    /// Quotes an argument the way the C runtime splits command lines.
    pub fn quote(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '"']) {
            return arg.to_owned();
        }

        let mut quoted = String::from("\"");
        let mut backslashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    // Backslashes before a quote are escapes themselves.
                    quoted.push_str(&"\\".repeat(backslashes + 1));
                    backslashes = 0;
                }
                _ => backslashes = 0,
            }
            quoted.push(c);
        }
        quoted.push_str(&"\\".repeat(backslashes));
        quoted.push('"');
        quoted
    }

    #[cfg(test)]
    mod tests {
        use super::quote;

        #[test]
        fn quotes_arguments_for_the_c_runtime() {
            for (arg, expected) in [
                ("plain", "plain"),
                (r"C:\dir\", r"C:\dir\"),
                ("", r#""""#),
                ("a b", r#""a b""#),
                (r"C:\a b\", r#""C:\a b\\""#),
                (r#"say "hi""#, r#""say \"hi\"""#),
                (r#"a\"b"#, r#""a\\\"b""#),
            ] {
                assert_eq!(quote(arg), expected);
            }
        }
    }
}
