#![cfg(all(unix, feature = "management"))]

use std::{io::Write as _, process::Stdio, time::Duration};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpListener,
    process::{Child, Command},
    time::timeout,
};

fn core_command() -> Command {
    let binary = std::env::var_os("NEXTEST_BIN_EXE_easytier_core")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_easytier-core").into());
    let mut command = Command::new(binary);
    let rpc = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    command
        .env_clear()
        .arg("--rpc-portal")
        .arg(rpc.local_addr().unwrap().to_string())
        .kill_on_drop(true);
    command
}

async fn expect_clean_shutdown(child: &mut Child) {
    assert!(
        Command::new("kill")
            .arg("-TERM")
            .arg(child.id().unwrap().to_string())
            .status()
            .await
            .unwrap()
            .success()
    );
    let status = timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("shutdown waited for the configuration input")
        .unwrap();
    assert!(status.success(), "{status}");
}

#[tokio::test]
async fn sigterm_during_initial_fetch_exits_cleanly_with_local_config() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut local = NamedTempFile::new().unwrap();
    local
        .write_all(b"listeners = []\ndhcp = false\n[flags]\ndisable_upnp = true\nenable_encryption = false\n")
        .unwrap();
    let mut child = core_command()
        .arg("--config-file")
        .arg(local.path())
        .arg("--config-url")
        .arg(format!(
            "http://{}/config.toml",
            server.local_addr().unwrap()
        ))
        .spawn()
        .unwrap();
    let request = async {
        let (socket, _) = server.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET /config.toml HTTP/1.1\r\n");
        socket
    };
    let _unanswered_request = tokio::select! {
        socket = timeout(Duration::from_secs(15), request) => socket.expect("no initial HTTP request"),
        status = child.wait() => panic!("exited before initial fetch: {status:?}"),
    };
    expect_clean_shutdown(&mut child).await;
}

#[tokio::test]
async fn sigterm_during_stdin_config_does_not_wait_for_eof() {
    let mut child = core_command()
        .args(["--config-file", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // Write more than the pipe can hold so the child has started reading.
    timeout(
        Duration::from_secs(15),
        stdin.write_all(&vec![b' '; 2 << 20]),
    )
    .await
    .unwrap()
    .unwrap();
    expect_clean_shutdown(&mut child).await;
}
