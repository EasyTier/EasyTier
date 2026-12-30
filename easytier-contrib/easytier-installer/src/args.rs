use crate::{network::Form, package::Source, platform};
use anyhow::{Context, Result, bail, ensure};
use rust_i18n::t;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
pub enum Action {
    Menu,
    Install,
    Update,
    Uninstall,
    Status,
}

#[derive(Clone)]
pub struct Args {
    pub action: Action,
    pub dir: PathBuf,
    pub service: Option<String>,
    pub source: Option<Source>,
    pub proxy: String,
    pub forms: Vec<Form>,
    pub server: Option<String>,
    pub yes: bool,
    pub files_only: bool,
    pub takeover: bool,
    pub purge: bool,
    pub defaults: bool,
    pub verbose: bool,
    pub elevated: bool,
}

impl Args {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut opts = Self {
            action: Action::Menu,
            dir: platform::default_dir(),
            service: None,
            source: None,
            proxy: std::env::var("GH_PROXY").unwrap_or_default(),
            forms: vec![],
            server: None,
            yes: false,
            files_only: false,
            takeover: false,
            purge: false,
            defaults: false,
            verbose: false,
            elevated: false,
        };
        let mut iter = args.iter();
        let mut secret = false;
        while let Some(arg) = iter.next() {
            let mut value = || {
                iter.next()
                    .filter(|s| !s.starts_with("--"))
                    .cloned()
                    .context(t!("bad_args"))
            };
            match arg.as_str() {
                "install" | "update" | "uninstall" | "status" if opts.action == Action::Menu => {
                    opts.action = match arg.as_str() {
                        "update" => Action::Update,
                        "uninstall" => Action::Uninstall,
                        "status" => Action::Status,
                        _ => Action::Install,
                    }
                }
                "--lang" => ensure!(matches!(value()?.as_str(), "en" | "zh-CN"), t!("bad_args")),
                "--gh-proxy" => opts.proxy = value()?,
                "--service-name" => opts.service = Some(value()?),
                "--install-dir" => opts.dir = value()?.into(),
                "--config-server" => opts.server = Some(value()?),
                "--version" | "--channel" | "--package-url" | "--package-file"
                    if opts.source.is_none() =>
                {
                    let v = value()?;
                    opts.source = Some(match arg.as_str() {
                        "--version" => Source::Tag(v),
                        "--package-url" => Source::Url(v),
                        "--package-file" => Source::File(v.into()),
                        _ => match v.as_str() {
                            "release" => Source::Release,
                            "nightly" => Source::Nightly,
                            "prerelease" => Source::Prerelease,
                            _ => bail!(t!("bad_args")),
                        },
                    });
                }
                "--network" => {
                    ensure!(opts.forms.is_empty() || secret, t!("bad_args"));
                    opts.forms.push(Form {
                        name: value()?,
                        ..Default::default()
                    });
                    secret = false;
                }
                "--network-secret" | "--ipv4" | "--peer" | "--proxy-cidr" | "--listeners" => {
                    let f = opts.forms.last_mut().context(t!("bad_args"))?;
                    let v = value()?;
                    match arg.as_str() {
                        "--network-secret" if !secret => {
                            f.secret = v;
                            secret = true;
                        }
                        "--ipv4" if f.ipv4.is_none() => f.ipv4 = Some(v),
                        "--peer" => f.peers.push(v),
                        "--proxy-cidr" => f.routes.push(v),
                        "--listeners" if f.listeners.is_none() => {
                            f.listeners = Some(if v.is_empty() {
                                vec![]
                            } else {
                                v.split(',').map(String::from).collect()
                            })
                        }
                        _ => bail!(t!("bad_args")),
                    }
                }
                "--verbose" => opts.verbose = true,
                "--elevated" => opts.elevated = true,
                "-y" | "--yes" => opts.yes = true,
                "--no-service" => opts.files_only = true,
                "--purge" => opts.purge = true,
                "--adopt-new-defaults" => opts.defaults = true,
                "--takeover" => opts.takeover = true,
                _ => bail!(t!("bad_args")),
            }
        }
        if opts.action == Action::Menu && opts.yes {
            opts.action = Action::Install;
        }
        ensure!(opts.forms.is_empty() || secret, t!("bad_args"));
        ensure!(
            !opts.purge || opts.action == Action::Uninstall,
            t!("bad_args")
        );
        ensure!(
            !opts.files_only || opts.forms.is_empty() && opts.server.is_none(),
            t!("bad_args")
        );
        if !matches!(opts.action, Action::Install | Action::Update) {
            ensure!(
                opts.source.is_none()
                    && opts.forms.is_empty()
                    && opts.server.is_none()
                    && !opts.files_only
                    && !opts.defaults,
                t!("bad_args")
            );
        }
        Ok(opts)
    }
}

pub fn help() {
    println!(
        "{}\n\n{}\n  easytier-installer [install | update | uninstall | status] [-y]\n\n{}\n  --channel release|nightly|prerelease   --version TAG\n  --package-url URL   --package-file ZIP\n\n{}\n  --network NAME --network-secret SECRET [--ipv4 CIDR] [--peer URL]\n  [--proxy-cidr CIDR] [--listeners URL,URL]   --config-server URL\n\n{}\n  --install-dir DIR   --service-name NAME   --lang zh-CN|en   --gh-proxy URL\n\n{}\n  -y/--yes   --no-service   --takeover   --adopt-new-defaults   --purge   --verbose\n\n{}\n  easytier-installer install -y\n  easytier-installer update --channel nightly -y\n  easytier-installer status",
        t!("help"),
        t!("actions"),
        t!("sources"),
        t!("group"),
        t!("opts"),
        t!("modes"),
        t!("examples")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_options_belong_to_preceding_group() {
        let parse =
            |s: &str| Args::parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let a=parse("install --network a --network-secret aa --network b --network-secret bb --peer tcp://192.0.2.1:10").unwrap();
        assert!(a.forms[0].peers.is_empty());
        assert_eq!(a.forms[1].peers.len(), 1);
        assert!(parse("install --network a --network b --network-secret bb").is_err());
        assert!(parse("update --version nightly --channel release").is_err());
    }

    #[test]
    fn only_menu_mode_enters_the_fullscreen_ui() {
        for (line, action) in [
            ("", Action::Menu),
            ("--lang zh-CN", Action::Menu),
            ("-y", Action::Install),
            ("install --yes --no-service", Action::Install),
            ("update --channel nightly", Action::Update),
            ("status --lang en", Action::Status),
            ("uninstall --purge -y", Action::Uninstall),
        ] {
            let args = line
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert!(Args::parse(&args).unwrap().action == action, "{line}");
        }
    }
}
