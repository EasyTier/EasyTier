/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Luis Liu. All rights reserved.
 *  Licensed under the MIT License. See License in the project root for license information.
 *--------------------------------------------------------------------------------------------*/
use super::Command;
use anyhow::{Result, anyhow};
use std::env;
use std::ffi::OsStr;
use std::process::{Command as StdCommand, Output};

// pkexec clears the environment. On Wayland, DISPLAY must be omitted so GDK does
// not fall back to an X server the elevated process cannot authenticate to.
const WAYLAND_ENV: &[&str] = &[
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS",
];
const X11_ENV: &[&str] = &["DISPLAY", "XAUTHORITY"];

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
        let mut command = StdCommand::new("pkexec");
        let on_wayland = env::var_os("WAYLAND_DISPLAY").is_some()
            && env::var("XDG_SESSION_TYPE").map(|v| v != "x11").unwrap_or(true);
        let display_keys: &[&str] = if on_wayland { WAYLAND_ENV } else { X11_ENV };
        let mut passthrough: Vec<(String, String)> = Vec::new();
        if let Some(home) = env::var_os("HOME")
            && let Some(home) = home.to_str()
        {
            passthrough.push(("HOME".to_string(), home.to_string()));
        }
        for key in display_keys {
            if let Some(value) = env::var_os(key)
                && let Some(value) = value.to_str()
            {
                passthrough.push(((*key).to_string(), value.to_string()));
            }
        }
        if on_wayland {
            passthrough.push(("GDK_BACKEND".to_string(), "wayland".to_string()));
        }

        command.arg("--disable-internal-agent");
        if !passthrough.is_empty() || self.cmd.get_envs().any(|(_, v)| v.is_some()) {
            command.arg("env");
            for (key, value) in &passthrough {
                command.arg(format!("{}={}", key, value));
            }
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
