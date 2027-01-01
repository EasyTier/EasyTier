//! Real subprocess tests. Only these fake iproute2 fixtures use /bin/sh;
//! production still launches the discovered ip binary directly, without a shell.
use super::*;
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};

struct Program {
    kernel: IpKernel,
    path: PathBuf,
    pid_path: PathBuf,
}
impl Program {
    fn new(body: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "native-ip-{}-{:x}.sh",
            std::process::id(),
            rand::random::<u64>()
        ));
        let pid_path = path.with_extension("pid");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pid_path)
            .unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .unwrap();
        let quoted = pid_path.to_str().unwrap().replace('\'', "'\\''");
        writeln!(file, "#!/bin/sh\nif [ \"${{1-}}\" = '--native-warmup' ]; then exit 0; fi\nprintf '%s' \"$$\" > '{quoted}'\n{body}").unwrap();
        drop(file);
        // macOS can assess a new shebang executable for >200ms on first launch.
        // Warm only that test fixture, never relax the production deadline.
        assert!(
            Command::new(&path)
                .arg("--native-warmup")
                .status()
                .unwrap()
                .success()
        );
        Self {
            kernel: IpKernel {
                ip: path.clone(),
                #[cfg(target_os = "linux")]
                base: std::fs::File::open("/proc/self/ns/net").unwrap(),
            },
            path,
            pid_path,
        }
    }
    fn pid(&self) -> nix::libc::pid_t {
        std::fs::read_to_string(&self.pid_path)
            .unwrap()
            .parse()
            .unwrap()
    }
    fn assert_reaped(&self) {
        let pid = self.pid();
        let mut status = 0;
        // SAFETY: status is writable; the PID came from our owned child fixture.
        assert_eq!(
            unsafe { nix::libc::waitpid(pid, &mut status, nix::libc::WNOHANG) },
            -1,
            "command left an unreaped child"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(nix::libc::ECHILD)
        );
        assert_eq!(
            unsafe { nix::libc::kill(pid, 0) },
            -1,
            "command left its child alive"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(nix::libc::ESRCH)
        );
    }
}
impl Drop for Program {
    fn drop(&mut self) {
        if let Ok(pid) = std::fs::read_to_string(&self.pid_path)
            .unwrap_or_default()
            .parse::<nix::libc::pid_t>()
        {
            let mut status = 0;
            // Only kill if waitpid proves it is still a living child of this
            // test process; never signal a PID that may have been reused.
            if unsafe { nix::libc::waitpid(pid, &mut status, nix::libc::WNOHANG) } == 0 {
                unsafe {
                    nix::libc::kill(pid, nix::libc::SIGKILL);
                    nix::libc::waitpid(pid, &mut status, 0);
                }
            }
        }
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(&self.pid_path);
    }
}

#[test]
fn command_drains_valid_json_larger_than_pipe_capacity() {
    let program = Program::new("exec /usr/bin/printf '[%262144s]' ''");
    let result = program.kernel.command(&[]);
    assert!(
        result.is_ok(),
        "valid 256KiB JSON blocked before the output cap: {result:?}"
    );
    let output = result.unwrap();
    assert_eq!(output.len(), 262146);
    assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), json!([]));
    program.assert_reaped();
}

#[test]
fn command_accepts_exactly_the_one_mib_output_cap() {
    let program = Program::new("exec /usr/bin/printf '%1048576s' ''");
    let output = program
        .kernel
        .command(&[])
        .expect("exactly 1MiB must be accepted");
    assert_eq!(output.len(), 1024 * 1024);
    assert!(output.iter().all(|b| *b == b' '));
    program.assert_reaped();
}

#[test]
fn command_rejects_one_byte_over_cap_without_returning_partial_output() {
    let program = Program::new("exec /usr/bin/printf '%1048577s' ''");
    let result = program.kernel.command(&[]);
    let Err(error) = result else {
        panic!("oversize stdout was accepted")
    };
    assert_eq!(error.to_string(), "iproute2 snapshot is too large");
    program.assert_reaped();
}

#[test]
fn command_deadline_kills_and_reaps_without_returning_partial_output() {
    let program = Program::new("printf 'NATIVE_PARTIAL'; trap '' TERM; while :; do :; done");
    let start = Instant::now();
    let result = program.kernel.command(&[]);
    let elapsed = start.elapsed();
    assert_eq!(
        result.unwrap_err().to_string(),
        "iproute2 command timed out"
    );
    assert!(
        elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(1),
        "200ms deadline returned after {elapsed:?}"
    );
    program.assert_reaped();
}

#[test]
fn command_discards_stdout_on_nonzero_exit() {
    let program = Program::new("printf 'NATIVE_PARTIAL'; exit 7");
    assert_eq!(
        program.kernel.command(&[]).unwrap_err().to_string(),
        "iproute2 command failed"
    );
    program.assert_reaped();
}
