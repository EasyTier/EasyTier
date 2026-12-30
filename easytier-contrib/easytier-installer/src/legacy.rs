//! Migrate only active or enabled install.sh instances for this directory.
use crate::{
    platform::run,
    service::{init, output},
};
use anyhow::{Result, ensure};
use rust_i18n::t;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const TEMPLATE: &str = "/etc/systemd/system/easytier@.service";
const OPENRC: &str = "/etc/init.d/easytier";

#[derive(PartialEq, Clone, serde::Serialize, serde::Deserialize)]
pub struct Legacy {
    script: String,
    pub configs: Vec<String>,
    path: PathBuf,
    instances: Vec<(String, bool, bool)>,
}

impl Legacy {
    pub fn detect(dir: &Path) -> Result<Option<Self>> {
        let path = match init() {
            "systemd" => TEMPLATE,
            "OpenRC" => OPENRC,
            _ => return Ok(None),
        };
        let config = dir.join("config");
        let script = fs::read_to_string(path).unwrap_or_default();
        if !script.contains(&format!("{}/", config.display())) {
            return Ok(None);
        }
        let mut instances = vec![];
        if path == OPENRC {
            let enabled = Path::new("/etc/runlevels/default/easytier").exists();
            let running = run(Command::new("rc-service").args(["easytier", "status"])).is_ok();
            if enabled || running {
                instances.push(("default".to_owned(), enabled, running));
            }
        } else {
            for entry in fs::read_dir(&config)? {
                let p = entry?.path();
                if p.extension().is_none_or(|s| s != "conf") {
                    continue;
                }
                let name = p.file_stem().unwrap().to_string_lossy().into_owned();
                let unit = format!("easytier@{name}.service");
                let enabled = output("systemctl", &["is-enabled", &unit]) == "enabled";
                let running = output("systemctl", &["is-active", &unit]) == "active";
                if enabled || running {
                    instances.push((name, enabled, running));
                }
            }
        }
        instances.sort();
        let mut configs = Vec::new();
        for (name, _, _) in &instances {
            let source = config.join(format!("{name}.conf"));
            ensure!(!source.is_symlink(), t!("dir_error"));
            configs.push(fs::read_to_string(source)?);
        }
        Ok(Some(Self {
            path: path.into(),
            instances,
            script,
            configs,
        }))
    }
    pub fn suspend(&self, backup: &Path) -> Result<()> {
        fs::copy(&self.path, backup.join("legacy"))?;
        for (name, enabled, running) in &self.instances {
            if init() == "systemd" {
                let unit = format!("easytier@{name}.service");
                if *running {
                    run(Command::new("systemctl").args(["stop", &unit]))?;
                }
                if *enabled {
                    run(Command::new("systemctl").args(["disable", &unit]))?;
                }
            } else {
                if *running {
                    run(Command::new("rc-service").args(["easytier", "stop"]))?;
                }
                if *enabled {
                    run(Command::new("rc-update").args(["del", "easytier", "default"]))?;
                }
            }
        }
        fs::remove_file(&self.path)?;
        if init() == "systemd" {
            run(Command::new("systemctl").arg("daemon-reload"))?;
        }
        Ok(())
    }
    pub fn restore(&self, backup: &Path) -> Result<()> {
        if !self.path.exists() {
            fs::copy(backup.join("legacy"), &self.path)?;
        }
        if init() == "systemd" {
            run(Command::new("systemctl").arg("daemon-reload"))?;
        }
        for (name, enabled, running) in &self.instances {
            if init() == "systemd" {
                let unit = format!("easytier@{name}.service");
                if *enabled {
                    run(Command::new("systemctl").args(["enable", &unit]))?;
                }
                if *running {
                    run(Command::new("systemctl").args(["start", &unit]))?;
                }
            } else {
                if *enabled {
                    run(Command::new("rc-update").args(["add", "easytier", "default"]))?;
                }
                if *running {
                    run(Command::new("rc-service").args(["easytier", "start"]))?;
                }
            }
        }
        Ok(())
    }
}
