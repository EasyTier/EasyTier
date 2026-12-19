use std::{env, process::Command};

pub fn core_command() -> Command {
    let binary = env::var_os("NEXTEST_BIN_EXE_easytier-core")
        .or_else(|| env::var_os("NEXTEST_BIN_EXE_easytier_core"))
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_easytier-core").into());
    let mut command = Command::new(binary);
    for (key, _) in env::vars_os() {
        let name = key.to_string_lossy().to_ascii_uppercase();
        if name.starts_with("ET_")
            || matches!(
                name.as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
            )
        {
            command.env_remove(key);
        }
    }
    command
}
