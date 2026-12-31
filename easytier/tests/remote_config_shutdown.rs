#![cfg(all(unix, feature = "management"))]

use std::{
    io::{self, Write as _},
    process::Stdio,
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, unix::pipe},
    process::{Child, ChildStdin, Command},
    time::{sleep, timeout},
};

mod common;

async fn shutdown_with_pending_input<T>(
    command: std::process::Command,
    pending_input: impl AsyncFn(ChildStdin) -> io::Result<T>,
) {
    let mut command = Command::from(command);
    command
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for attempt in 1..=3 {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut child = command
            .env("ET_RPC_PORTAL", addr.to_string())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let ready = tokio::select! {
            result = timeout(Duration::from_secs(15), pending_input(stdin)) => Some(result.expect("config input not reached")),
            _ = child.wait() => None,
        };
        if let Some(Ok(_keep_input_open)) = ready {
            expect_clean_shutdown(child).await;
            return;
        }
        let output = timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        // The CLI binds after the temporary listener releases its port.
        let collision = stderr.contains("failed to listen")
            && stderr.contains(&format!("os error {}", nix::libc::EADDRINUSE));
        assert!(
            attempt < 3 && !output.status.success() && collision,
            "startup failed: {}: {stderr}",
            output.status
        );
    }
}

async fn expect_clean_shutdown(child: Child) {
    assert!(
        Command::new("kill")
            .arg("-TERM")
            .arg(child.id().unwrap().to_string())
            .status()
            .await
            .unwrap()
            .success()
    );
    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("shutdown waited for the configuration input")
        .unwrap();
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn sigterm_during_initial_fetch_exits_cleanly_with_local_config() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut local = NamedTempFile::new().unwrap();
    local
        .write_all(b"listeners = []\ndhcp = false\n[flags]\ndisable_upnp = true\nenable_encryption = false\n")
        .unwrap();
    let mut command = common::core_command();
    command
        .arg("--config-file")
        .arg(local.path())
        .arg("--config-url")
        .arg(format!(
            "http://{}/config.toml",
            server.local_addr().unwrap()
        ));
    shutdown_with_pending_input(command, async |_| {
        let (socket, _) = server.accept().await?;
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await?;
        assert_eq!(line, "GET /config.toml HTTP/1.1\r\n");
        Ok(socket)
    })
    .await;
}

#[tokio::test]
async fn sigterm_during_stdin_config_does_not_wait_for_eof() {
    let mut command = common::core_command();
    command.args(["--config-file", "-"]);
    shutdown_with_pending_input(command, async |mut stdin: ChildStdin| {
        // Write more than the pipe can hold so the child has started reading.
        stdin.write_all(&vec![b' '; 2 << 20]).await?;
        Ok(stdin)
    })
    .await;
}

#[tokio::test]
async fn sigterm_during_fifo_config_does_not_wait_for_eof() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("config.fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut command = common::core_command();
    command.arg("--config-file").arg(&fifo);
    shutdown_with_pending_input(command, async |_| {
        loop {
            match pipe::OpenOptions::new().open_sender(&fifo) {
                Err(error) if error.raw_os_error() == Some(nix::libc::ENXIO) => {
                    sleep(Duration::from_millis(10)).await;
                }
                result => return result,
            }
        }
    })
    .await;
}
