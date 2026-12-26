//! Probe the native registry before a package (and thus its CLI) is available.
use crate::{
    platform::{self, CLI, CORE, run},
    ui,
};
use anyhow::{Context, Result, bail, ensure};
use rust_i18n::t;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::Duration,
};

pub const DEFAULT: &str = "easytier-core";

pub fn init() -> &'static str {
    match std::env::consts::OS {
        "windows" => "SCM",
        "macos" => "launchd",
        "freebsd" => "rc.d",
        "linux" if Path::new("/run/systemd/system").exists() => "systemd",
        "linux" if Path::new("/sbin/rc-service").exists() => "OpenRC",
        _ => "-",
    }
}

fn unit(name: &str) -> PathBuf {
    match init() {
        "systemd" => format!("/etc/systemd/system/{name}.service"),
        "OpenRC" => format!("/etc/init.d/{name}"),
        "launchd" => format!("/Library/LaunchDaemons/{name}.plist"),
        "rc.d" => format!("/usr/local/etc/rc.d/{name}"),
        _ => String::new(),
    }
    .into()
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
        t!("invalid_service")
    );
    Ok(())
}

pub fn validate_server(server: &str) -> Result<()> {
    ensure!(
        url::Url::parse(server).is_ok_and(|u| u.host().is_some())
            && !server
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "\"'$\u{60}\\;|<>()".contains(c)),
        t!("invalid_server")
    );
    Ok(())
}

pub fn masked(server: Option<&str>) -> String {
    server
        .and_then(|s| url::Url::parse(s).ok())
        .map(|u| format!("{}://{}/***", u.scheme(), u.host_str().unwrap_or_default()))
        .unwrap_or_else(|| "-".into())
}

pub fn output(program: &str, args: &[&str]) -> String {
    run(Command::new(program).args(args)).unwrap_or_default()
}

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Service {
    pub name: String,
    pub registered: bool,
    pub running: bool,
    pub auto: bool,
    pub definition: String,
    #[cfg(windows)]
    work_dir: Option<String>,
}

#[cfg(windows)]
pub fn windows_state(
    name: &str,
) -> Result<windows_sys::Win32::System::Services::SERVICE_STATUS_PROCESS> {
    use std::ptr::null;
    use windows_sys::Win32::System::Services::*;
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: NUL-terminated service name, valid status buffer and both
    // handles closed after use, including on a failed query.
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        ensure!(!manager.is_null(), t!("service_error"));
        let service = OpenServiceW(manager, wide.as_ptr(), SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        ensure!(!service.is_null(), t!("service_error"));
        let mut status = SERVICE_STATUS_PROCESS::default();
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of_val(&status) as u32,
            &mut 0,
        );
        CloseServiceHandle(service);
        ensure!(ok != 0, t!("service_error"));
        Ok(status)
    }
}

#[cfg(windows)]
fn work_key() -> Result<winreg::RegKey> {
    use winreg::{RegKey, enums::*};
    let view = if std::env::var_os("ProgramW6432").is_some() || cfg!(target_pointer_width = "64") {
        KEY_WOW64_64KEY
    } else {
        KEY_WOW64_32KEY
    };
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_flags(
        r"SOFTWARE\EasyTier\Service\WorkDir",
        KEY_QUERY_VALUE | KEY_SET_VALUE | view,
    )?;
    Ok(key)
}

#[cfg(windows)]
pub fn clear_work_dir(name: &str, dir: &Path) -> Result<()> {
    use winreg::{RegKey, enums::*};
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            r"SOFTWARE\EasyTier\Service\WorkDir",
            KEY_QUERY_VALUE | KEY_SET_VALUE | view,
        ) && let Ok(value) = key.get_value::<String, _>(name)
            && Path::new(value.trim_start_matches(r"\\?\")) == dir
        {
            key.delete_value(name)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_probe(name: &str) -> Result<Service> {
    use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
    let registered = match &key {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => bail!(t!("service_error")),
    };
    let auto = key
        .as_ref()
        .is_ok_and(|k| k.get_value::<u32, _>("Start").ok() == Some(2));
    let definition = if let Ok(k) = key {
        k.get_value("ImagePath")?
    } else {
        String::new()
    };
    let running = registered
        && windows_state(name)?.dwCurrentState
            == windows_sys::Win32::System::Services::SERVICE_RUNNING;
    Ok(Service {
        name: name.into(),
        registered,
        running,
        auto,
        definition,
        work_dir: RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(
                r"SOFTWARE\EasyTier\Service\WorkDir",
                winreg::enums::KEY_READ | winreg::enums::KEY_WOW64_64KEY,
            )
            .ok()
            .and_then(|k| k.get_value(name).ok()),
    })
}

impl Service {
    pub fn probe(name: &str) -> Result<Self> {
        validate_name(name)?;
        #[cfg(windows)]
        {
            windows_probe(name)
        }
        #[cfg(unix)]
        {
            let path = unit(name);
            let mut registered = path.try_exists()?;
            let mut definition = if registered {
                fs::read_to_string(&path)?
            } else {
                String::new()
            };
            let (running, auto) = match init() {
                "systemd" => {
                    let status = run(Command::new("systemctl").args([
                        "show",
                        &format!("{name}.service"),
                        "-p",
                        "LoadState,ActiveState,UnitFileState,FragmentPath",
                    ]))?;
                    registered |= !status.contains("LoadState=not-found");
                    if definition.is_empty()
                        && let Some(p) = status
                            .lines()
                            .find_map(|l| l.strip_prefix("FragmentPath="))
                            .filter(|p| !p.is_empty())
                    {
                        definition = fs::read_to_string(p)?;
                    }
                    (
                        status.contains("ActiveState=active"),
                        status.contains("UnitFileState=enabled"),
                    )
                }
                "launchd" => {
                    let state = output("launchctl", &["print", &format!("system/{name}")]);
                    registered |= !state.is_empty();
                    if path.exists() {
                        definition = run(Command::new("plutil")
                            .args(["-extract", "ProgramArguments", "json", "-o", "-"])
                            .arg(path))
                        .ok()
                        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                        .map(|a| a.join(" "))
                        .unwrap_or(definition);
                    }
                    (
                        state.contains("state = running"),
                        registered
                            && !output("launchctl", &["print-disabled", "system"])
                                .contains(&format!("\"{name}\" => disabled")),
                    )
                }
                "rc.d" if registered => (
                    run(Command::new("service").args([name, "onestatus"])).is_ok(),
                    output(
                        "sysrc",
                        &["-n", &format!("{}_enable", name.replace('-', "_"))],
                    )
                    .eq_ignore_ascii_case("yes"),
                ),
                "OpenRC" if registered => (
                    run(Command::new("rc-service").args([name, "status"])).is_ok(),
                    Path::new("/etc/runlevels/default").join(name).exists(),
                ),
                _ => (false, false),
            };
            Ok(Self {
                name: name.to_owned(),
                registered,
                running,
                auto,
                definition,
            })
        }
    }

    pub fn argument(&self, key: &str) -> Option<String> {
        for (i, _) in self.definition.match_indices(key) {
            if i > 0 && !self.definition[..i].ends_with([' ', '"', '=']) {
                continue;
            }
            let rest = &self.definition[i + key.len()..];
            if !rest.starts_with(['=', ' ']) {
                continue;
            }
            let rest = rest.trim_start_matches(['=', ' ']);
            if let Some(quoted) = rest.strip_prefix('"') {
                return Some(quoted.split_once('"')?.0.to_owned());
            }
            return Some(
                rest.split_whitespace()
                    .next()?
                    .trim_end_matches(['"', '\'', '}', ')'])
                    .to_owned(),
            );
        }
        None
    }

    /// Reject launch options whose effect cannot be represented by the new
    /// config directory. Without this check an idle daemon can look healthy
    /// even after losing the old command-line network.
    pub fn import_files(&self) -> Result<Vec<PathBuf>> {
        if !self.registered {
            return Ok(vec![]);
        }
        let args = match init() {
            "systemd" => self
                .definition
                .lines()
                .find_map(|l| l.trim().strip_prefix("ExecStart=")),
            "OpenRC" => self
                .definition
                .lines()
                .find_map(|l| l.trim().strip_prefix("command_args="))
                .map(|s| s.trim_matches('"')),
            "rc.d" => self.definition.lines().find_map(|l| {
                l.split_once("_options=\"")
                    .map(|(_, v)| v.trim_end_matches(['"', '}']))
            }),
            _ => Some(self.definition.as_str()),
        }
        .context(t!("unsupported_import"))?;
        parse_import(args, matches!(init(), "OpenRC" | "rc.d"))
    }

    // A service may still run our binary after its configuration source
    // was changed by hand. Do not edit or sample that directory as ours.
    pub fn manages(&self, dir: &Path) -> bool {
        self.belongs(dir)
            && self
                .argument("--config-dir")
                .is_some_and(|path| Path::new(&path) == dir.join("config"))
            && self.argument("--config-file").is_none()
            && self.argument("-c").is_none()
    }
    pub fn belongs(&self, dir: &Path) -> bool {
        let path = dir.join(CORE);
        let executable = path.to_string_lossy();
        let prefix = match init() {
            "systemd" => "ExecStart=",
            "OpenRC" => "command=",
            "rc.d" => "procname=",
            _ => "",
        };
        self.definition
            .lines()
            .filter_map(|l| l.trim().strip_prefix(prefix))
            .any(|part| {
                let part = part.trim_start_matches('"').trim_start_matches(r"\\?\");
                part == executable
                    || part
                        .strip_prefix(executable.as_ref())
                        .is_some_and(|r| r.starts_with([' ', '"']))
            })
    }

    pub fn show(&self) {
        let state = if self.running {
            t!("running")
        } else if self.registered {
            t!("stopped")
        } else {
            t!("free")
        };
        println!(
            "{}: {} ({state}, {}: {})",
            t!("service"),
            self.name,
            t!("auto"),
            if self.auto { t!("yes") } else { t!("no") }
        );
        if self.registered {
            for line in self.definition.lines().filter(|l| {
                l.contains("easytier-core")
                    || l.starts_with("ExecStart=")
                    || l.contains("--config-")
            }) {
                // Service definitions may contain quoted, whitespace-bearing secrets.
                if line.contains("secret") || line.contains("token=") {
                    println!("  ***");
                    continue;
                }
                let mut hide = false;
                let safe = line
                    .split_whitespace()
                    .map(|w| {
                        let mask = hide
                            || w.contains("://")
                            || w.contains("secret=")
                            || w.contains("token=");
                        hide = w.contains("secret")
                            || w.contains("token")
                            || w.contains("config-server");
                        if mask { "***" } else { w }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                println!("  {safe}");
            }
        }
    }

    fn cli(&self, dir: &Path, op: &str) -> Command {
        let mut cmd = Command::new(dir.join(CLI));
        cmd.args(["service", "--name", &self.name, op]);
        cmd
    }
    pub fn stop(&self, dir: &Path) -> Result<()> {
        if init() == "systemd" {
            run(Command::new("systemctl").args(["stop", &self.name]))?;
        } else if Self::probe(&self.name)?.running {
            run(&mut self.cli(dir, "stop"))?;
        }
        for _ in 0..60 {
            #[cfg(windows)]
            let stopped = windows_state(&self.name)?.dwCurrentState
                == windows_sys::Win32::System::Services::SERVICE_STOPPED;
            #[cfg(unix)]
            let stopped = !Self::probe(&self.name)?.running;
            if stopped {
                return Ok(());
            }
            sleep(Duration::from_millis(500));
        }
        bail!(t!("service_error"))
    }

    pub fn uninstall(&self, dir: &Path) -> Result<()> {
        if !Self::probe(&self.name)?.registered {
            return Ok(());
        }
        self.stop(dir)?;
        if init() == "rc.d" {
            run(Command::new("service").args([&self.name, "delete"]))?;
            fs::remove_file(unit(&self.name))?;
        } else {
            run(&mut self.cli(dir, "uninstall"))?;
        }
        if init() == "systemd" {
            run(Command::new("systemctl").arg("daemon-reload"))?;
        }
        ensure!(!Self::probe(&self.name)?.registered, t!("service_error"));
        Ok(())
    }

    pub fn install(&self, dir: &Path, server: Option<&str>) -> Result<()> {
        let mut cmd = self.cli(dir, "install");
        cmd.args(["--display-name", &self.name, "--core-path"])
            .arg(dir.join(CORE))
            .arg("--service-work-dir")
            .arg(dir);
        if init() == "rc.d" {
            fs::create_dir_all("/usr/local/etc/rc.d")?;
            cmd.args(["--disable-autostart", "true"]);
        }
        cmd.args([
            "--core-args",
            "--daemon",
            "--disable-env-parsing",
            "--config-dir",
        ])
        .arg(dir.join("config"));
        let escaped;
        if let Some(s) = server {
            // systemd expands percent specifiers even inside arguments.
            escaped = if init() == "systemd" {
                s.replace('%', "%%")
            } else {
                s.to_string()
            };
            cmd.args(["--config-server", &escaped]);
        }
        #[cfg(windows)]
        if self.registered {
            // Updating only ImagePath retains the existing SCM identity,
            // dependencies, startup mode and failure actions.
            let executable = dir.join(CORE);
            let image = std::iter::once(executable.as_os_str())
                .chain(cmd.get_args().skip_while(|s| *s != "--core-args").skip(1))
                .map(|s| crate::elevate::quote(&s.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" ");
            run(Command::new("sc.exe").args(["config", &self.name, "binPath=", &image]))?;
            work_key()?.set_value(&self.name, &dir.as_os_str().to_os_string())?;
            return Ok(());
        }
        run(&mut cmd)?;
        if init() == "rc.d" {
            // v2.7.x uses the literal service label in shell variable names.
            // Keep the public rc.d filename and PROVIDE label, normalize only variables.
            let path = unit(&self.name);
            let shell = self.name.replace('-', "_");
            let script = fs::read_to_string(&path)?
                .replace(
                    &format!("name=\"{}\"", self.name),
                    &format!("name=\"{shell}\""),
                )
                .replace(&format!("{}_enable", self.name), &format!("{shell}_enable"))
                .replace(
                    &format!("{}_options", self.name),
                    &format!("{shell}_options"),
                )
                .replace(&format!("{}_chdir", self.name), &format!("{shell}_chdir"));
            fs::write(path, script)?;
            run(Command::new("service").args([&self.name, "enable"]))?;
        }
        Ok(())
    }

    pub fn start(&self, dir: &Path) -> Result<()> {
        if !Self::probe(&self.name)?.running {
            if init() == "rc.d" {
                // rc.d daemon inherits output handles. Capturing its pipes would wait forever.
                run(Command::new("service")
                    .args([&self.name, "start"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null()))?;
            } else {
                // launchd may start it between the status check and CLI start.
                if let Err(error) = run(&mut self.cli(dir, "start"))
                    && !Self::probe(&self.name)?.running
                {
                    return Err(error);
                }
            }
        }
        ui::info(&t!("observe"));
        crate::jobs::step("job_observe");
        for sample in 1..=12 {
            sleep(Duration::from_millis(500));
            ensure!(Self::probe(&self.name)?.running, t!("service_error"));
            crate::jobs::progress(sample, 12, 0);
        }
        Ok(())
    }

    pub fn snapshot(&self, backup: &Path) -> Result<()> {
        if self.registered {
            if cfg!(windows) {
                platform::write(&backup.join("service"), &self.definition)?;
            } else {
                fs::copy(unit(&self.name), backup.join("service")).context(t!("service_error"))?;
            }
        }
        Ok(())
    }

    pub fn restore(&self, dir: &Path, backup: &Path) -> Result<()> {
        if !self.registered {
            return Ok(());
        }
        #[cfg(windows)]
        {
            let _ = backup;
            run(Command::new("sc.exe").args(["config", &self.name, "binPath=", &self.definition]))?;
            let key = work_key()?;
            if let Some(old) = &self.work_dir {
                key.set_value(&self.name, old)?;
            } else if key.get_raw_value(&self.name).is_ok() {
                key.delete_value(&self.name)?;
            }
        }
        #[cfg(unix)]
        {
            let path = unit(&self.name);
            fs::copy(backup.join("service"), &path)?;
            match init() {
                "systemd" => {
                    run(Command::new("systemctl").arg("daemon-reload"))?;
                    if self.auto {
                        run(Command::new("systemctl").args(["enable", &self.name]))?;
                    }
                }
                "launchd" => {
                    run(Command::new("launchctl")
                        .args(["bootstrap", "system"])
                        .arg(&path))?;
                }
                "OpenRC" if self.auto => {
                    run(Command::new("rc-update").args(["add", &self.name, "default"]))?;
                }
                "rc.d" if self.auto => {
                    run(Command::new("service").args([&self.name, "enable"]))?;
                }
                _ => {}
            }
        }
        if self.running {
            self.start(dir)?;
        }
        Ok(())
    }
}

fn parse_import(command: &str, args_only: bool) -> Result<Vec<PathBuf>> {
    let mut quoted = false;
    let mut words = command
        .split(|c: char| {
            if c == '"' {
                quoted = !quoted;
            }
            !quoted && c.is_whitespace()
        })
        .filter(|word| !word.is_empty())
        .map(|s| s.trim_matches('"'))
        .peekable();
    if !args_only {
        ensure!(
            words.next().is_some_and(|s| s.ends_with(CORE)),
            t!("unsupported_import")
        );
    }
    let mut files = vec![];
    let mut source = false;
    while let Some(word) = words.next() {
        let (flag, value) = word
            .split_once('=')
            .map_or((word, None), |(k, v)| (k, Some(v)));
        match flag {
            "--daemon" => source = true,
            "--disable-env-parsing" => {}
            "-w" | "--config-server" | "--config-dir" => {
                ensure!(
                    value
                        .or_else(|| words.next())
                        .is_some_and(|s| !s.is_empty() && !s.starts_with('-')),
                    t!("unsupported_import")
                );
                source = true;
            }
            "-c" | "--config-file" => {
                let first = value
                    .or_else(|| words.next())
                    .context(t!("unsupported_import"))?;
                files.extend(first.split(',').map(PathBuf::from));
                while let Some(path) = words.next_if(|s| !s.starts_with('-')) {
                    files.extend(path.split(',').map(PathBuf::from));
                }
                source = true;
            }
            _ => bail!(t!("unsupported_import")),
        }
    }
    ensure!(source, t!("unsupported_import"));
    Ok(files)
}

pub fn discover(print: bool) -> (Vec<(String, PathBuf)>, Vec<String>) {
    let mut other = vec![];
    let services = match init() {
        "systemd" => ["list-unit-files", "list-units"]
            .map(|op| {
                output(
                    "systemctl",
                    &[op, "--all", "--no-legend", "--plain", "*easytier*.service"],
                )
            })
            .join("\n"),
        "launchd" => output("launchctl", &["list"]),
        "SCM" => output("sc.exe", &["query", "type=", "service", "state=", "all"]),
        "OpenRC" => output("rc-service", &["-l"]),
        "rc.d" => output("service", &["-l"]),
        _ => String::new(),
    };
    let mut choices = vec![];
    let mut seen = std::collections::BTreeSet::new();
    for line in services
        .lines()
        .filter(|l| l.to_ascii_lowercase().contains("easytier"))
    {
        let name = match init() {
            "launchd" | "SCM" => line.split_whitespace().last(),
            _ => line.split_whitespace().next(),
        }
        .unwrap_or_default()
        .trim_end_matches(".service");
        if !name.to_ascii_lowercase().contains("easytier") || !seen.insert(name) {
            continue;
        }
        if name.contains('@') {
            other.push(name.to_owned());
            if print {
                println!("  {name}");
            }
            continue;
        }
        if let Ok(svc) = Service::probe(name)
            && svc.registered
        {
            other.push(name.to_owned());
            if print && name != DEFAULT {
                if name == "easytier-gui"
                    || svc.definition.to_ascii_lowercase().contains("easytier-gui")
                {
                    println!("  {} · {}", t!("desktop"), name);
                } else {
                    svc.show();
                }
            }
            if let Some(path) = svc.argument("--config-dir").map(PathBuf::from)
                && let Some(dir) = path.parent()
                && dir.is_absolute()
                && svc.manages(dir)
            {
                choices.push((name.to_owned(), dir.to_owned()));
            }
        }
    }
    for path in [
        "/Applications/EasyTier.app",
        "/usr/sbin/easytier-core",
        "/etc/init.d/easytier",
        "/etc/systemd/system/easytier@.service",
        r"C:\Program Files\EasyTier\easytier-gui.exe",
    ] {
        if Path::new(path).exists() {
            other.push(path.to_owned());
            if !print {
                continue;
            }
            if path.ends_with(".app") || path.ends_with("gui.exe") {
                println!("  {} · {path}", t!("desktop"));
            } else {
                println!("  {path}");
            }
        }
    }
    if print && let Some(paths) = std::env::var_os("PATH") {
        for exe in [CORE, CLI] {
            if let Some(path) = std::env::split_paths(&paths)
                .map(|p| p.join(exe))
                .find(|p| p.is_absolute() && p.is_file() && platform::trusted(p))
            {
                println!(
                    "  {} {}",
                    path.display(),
                    output(&path.to_string_lossy(), &["--version"])
                );
            }
        }
    }
    (choices, other)
}

// Another installation (including the GUI) may own the default RPC port.
// Query by UUID and never display another daemon's network list.
pub fn live(dir: &Path, nets: &[crate::network::Network]) {
    let cli = dir.join(CLI);
    if !platform::trusted(&cli) {
        return;
    }
    let mut port = 15888;
    for net in nets.iter().filter(|n| n.enabled) {
        let Some(id) = net.instance_id() else {
            continue;
        };
        let first = port;
        for candidate in std::iter::once(first).chain((15888..=15900).filter(|p| *p != first)) {
            let portal = format!("127.0.0.1:{candidate}");
            let args = ["-p", &portal, "-i", id];
            let query = |verb: &str| run(Command::new(&cli).args(args).arg(verb));
            if let Ok(node) = query("node") {
                port = candidate;
                ui::info(&format!("{} ({id})\n{node}", net.name()));
                if let Ok(peers) = query("peer") {
                    ui::info(&peers);
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takeover_checks_all_config_sources() {
        let args = r#"-c /a.toml /b.toml,/c.toml -w https://host/path"#;
        assert_eq!(parse_import(args, true).unwrap().len(), 3);
        assert!(parse_import("--network-name legacy --network-secret old", true).is_err());
        assert!(parse_import("--config-dir /etc/network --network-name extra", true).is_err());
        assert!(
            parse_import("--daemon --config-dir /etc/network", true)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn quoted_service_arguments_and_redaction() {
        let svc=Service{
            name:DEFAULT.into(),
            registered:true,
            running:true,
            auto:true,
            #[cfg(windows)]
            work_dir:None,
            definition:r#""\\?\C:\Program Files\EasyTier\easytier-core.exe" --config-dir "C:\Program Files\EasyTier\config" --config-server https://host/private?key=test"#.into()
        };
        assert_eq!(
            svc.argument("--config-dir").as_deref(),
            Some(r"C:\Program Files\EasyTier\config")
        );
        assert_eq!(
            masked(svc.argument("--config-server").as_deref()),
            "https://host/***"
        );
        assert!(svc.argument("-c").is_none());
    }
}
