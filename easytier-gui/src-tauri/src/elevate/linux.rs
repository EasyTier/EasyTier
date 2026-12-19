/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Luis Liu. All rights reserved.
 *  Licensed under the MIT License. See License in the project root for license information.
 *--------------------------------------------------------------------------------------------*/
use super::Command;
use anyhow::{Result, anyhow};
use std::env;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command as StdCommand, Output};

#[cfg(test)]
mod tests;

fn wayland_display(get_env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let display = get_env("WAYLAND_DISPLAY")?;
    if display.is_empty()
        || get_env("XDG_SESSION_TYPE").as_deref() == Some("x11")
        || get_env("GDK_BACKEND").as_deref() == Some("x11")
    {
        return None;
    }

    let display = PathBuf::from(display);
    if display.is_absolute() {
        return Some(display);
    }

    let runtime_dir = PathBuf::from(get_env("XDG_RUNTIME_DIR")?);
    runtime_dir.is_absolute().then(|| runtime_dir.join(display))
}

/// The implementation of state check and elevated executing varies on each platform
impl Command {
    /// Check the state the current program running
    ///
    /// Return `true` if the program is running as root, otherwise false
    pub fn is_elevated() -> bool {
        let uid = unsafe { libc::getuid() };
        uid == 0
    }

    /// Prompting the user with a graphical OS dialog for the root password,
    /// excuting the command with escalated privileges, and return the output
    pub fn output(&self) -> Result<Output> {
        Ok(self.elevated_command()?.output()?)
    }

    /// Build the elevated command so callers can configure its standard streams.
    pub fn elevated_command(&self) -> Result<StdCommand> {
        self.elevated_command_with_env(|key| env::var(key).ok())
    }

    fn elevated_command_with_env(
        &self,
        get_env: impl Fn(&str) -> Option<String>,
    ) -> Result<StdCommand> {
        let mut command = StdCommand::new("pkexec");
        let mut passthrough = Vec::new();
        for key in ["DISPLAY", "XAUTHORITY", "HOME"] {
            if let Some(value) = get_env(key) {
                passthrough.push(format!("{key}={value}"));
            }
        }
        if let Some(display) = wayland_display(&get_env) {
            passthrough.push(format!("WAYLAND_DISPLAY={}", display.display()));
            if let Some(backend) = get_env("GDK_BACKEND") {
                passthrough.push(format!("GDK_BACKEND={backend}"));
            } else {
                passthrough.push("GDK_BACKEND=wayland,x11".to_string());
            }
        }

        command.arg("--disable-internal-agent");
        if !passthrough.is_empty() || self.cmd.get_envs().any(|(_, v)| v.is_some()) {
            command.arg("env").args(passthrough);
            for (k, v) in self.cmd.get_envs() {
                if let Some(value) = v {
                    command.arg(format!(
                        "{}={}",
                        k.to_str().ok_or(anyhow!("invalid key"))?,
                        value.to_str().ok_or(anyhow!("invalid value"))?
                    ));
                }
            }
        }

        command.arg(self.cmd.get_program());
        let args: Vec<&OsStr> = self.cmd.get_args().collect();
        if !args.is_empty() {
            command.args(args);
        }

        Ok(command)
    }
}
