//! Interactive and scripted installs share the same preflight, plan and transaction.
rust_i18n::i18n!("locales", fallback = "en");

mod args;
mod draft;
mod elevate;
mod install;
mod jobs;
mod legacy;
mod live;
mod manage;
mod network;
mod package;
mod platform;
mod service;
mod tui;
mod ui;

use anyhow::{Result, bail, ensure};
use args::{Action, Args};
use install::Installation;

use rust_i18n::t;
use std::{
    env, fs,
    io::{self, IsTerminal},
    process::ExitCode,
};
use ui::{Back, confirm, info, select, warn};

fn summary(app: &Installation) {
    println!("{}: {}", t!("directory"), app.dir.display());
    if let Some(r) = &app.record {
        println!(
            "{}: EasyTier {} ({})",
            t!("installed"),
            r.version,
            r.channel
        );
    } else if !app.conflict() {
        println!("{}: {}", t!("installed"), t!("none"));
    }
    if !app.files_only {
        app.service.show();
        app.old.show();
    }
    if app.conflict() {
        warn(&t!("conflict"));
    }
}

fn perform(opts: &Args, platform: &str, interactive: bool) -> Result<()> {
    let action = opts.action;
    let free = platform::check_dir(&opts.dir)?;
    println!(
        "{}: {} ({:.1} GiB)",
        t!("directory"),
        opts.dir.display(),
        free as f64 / 1073741824.
    );
    let _lock = platform::lock(&opts.dir)?;
    let mut app = Installation::inspect(&opts.dir, opts.service.as_deref(), opts.files_only)?;
    let _service_lock = if app.files_only {
        None
    } else {
        Some(platform::service_lock(&app.service.name)?)
    };
    if action != Action::Uninstall {
        summary(&app);
    }
    if !app.files_only {
        ensure!(service::init() != "-", t!("unsupported_init"));
    }
    if app.files_only && app.service.registered && app.service.belongs(&app.dir) {
        bail!(t!("conflict"));
    }
    if !app.files_only && matches!(app.service.name.as_str(), "easytier" | "easytier-gui") {
        warn(&t!("gui"));
        ensure!(opts.yes || interactive && confirm(&t!("gui"), false)?, Back);
    }
    if app.conflict() {
        if !opts.takeover {
            bail!("{} {}2", t!("collision"), opts.dir.display());
        }
        if interactive {
            ensure!(confirm(&t!("take_confirm"), false)?, Back);
        }
        app.takeover = true;
    } else if app.record.is_none() && action != Action::Install {
        bail!(t!("not_found"))
    }
    if action == Action::Uninstall {
        summary(&app);
        info(&t!("confirm_managed"));
        if let Some(record) = &app.record {
            for file in &record.files {
                println!("  {}", app.dir.join(file).display());
            }
            for backup in &record.backups {
                println!("  {}", app.dir.join(backup).display());
            }
        }
        let purge = opts.purge;
        if interactive {
            ensure!(confirm(&t!("confirm"), false)?, Back);
        }
        if purge && interactive {
            ensure!(confirm(&t!("sure"), false)?, Back);
        }
        app.uninstall(purge)?;
        let _ = fs::remove_dir(&opts.dir);
        ui::success(&t!("complete"));
        return Ok(());
    }
    let mut plan = app.plan()?;
    if !opts.proxy.is_empty() {
        warn(&t!("trust"));
    }
    let pkg = package::resolve(
        &opts.source.clone().unwrap_or_default(),
        platform,
        &opts.proxy,
        interactive,
    )?;
    if pkg.channel == "nightly"
        && app
            .record
            .as_ref()
            .is_some_and(|r| Some(&r.sha256) == pkg.sha256.as_ref())
    {
        info(&t!("same"));
        if interactive {
            select(&t!("same"), &[&t!("reinstall")], 0)?;
        }
    }
    {
        if let Some(server) = &opts.server {
            service::validate_server(server)?;
            plan.server = Some(server.clone());
        }
        for form in opts.forms.clone() {
            plan.nets.push(network::Network::new(form)?);
        }
    }
    if app.files_only {
        ensure!(
            opts.forms.is_empty() && opts.server.is_none(),
            t!("bad_args")
        );
    }
    let mut changed = false;
    if opts.defaults {
        for net in &mut plan.nets {
            changed |= net.adopt_defaults(interactive)?;
        }
    }
    if app.takeover && opts.dir.join(platform::CORE).is_file() && !app.files_only {
        ensure!(
            platform::trusted(&opts.dir.join(platform::CORE)),
            t!("dir_error")
        );
        install::check(&opts.dir.join(platform::CORE), &opts.dir, &plan.nets)?;
    }
    {
        println!(
            "{}: {}   {}: {}",
            t!("language"),
            &*rust_i18n::locale(),
            t!("directory"),
            opts.dir.display()
        );
        if let Some(old) = &app.record {
            print!("{} ({}) → ", old.version, old.channel);
        }
        println!("{} ({})", pkg.version, pkg.channel);
        if !app.files_only {
            println!(
                "{}: {} ({}: {})",
                t!("service"),
                app.service.name,
                t!("auto"),
                t!("yes")
            );
            plan.show();
            if interactive {
                plan.confirm_server()?;
            }
            if !changed && action == Action::Update {
                info(&t!("no_diff"));
            } else if changed {
                info(&t!("adopt"));
            }
        }
        #[cfg(unix)]
        info(&t!("links"));
        if interactive && !confirm(&t!("start_install"), true)? {
            bail!(Back);
        }
        app.apply(&plan, Some(&pkg), true)?;
    }
    ui::success(&t!("complete"));
    if app.files_only {
        println!(
            "{} --help\neasytier-installer uninstall --install-dir \"{}\"",
            opts.dir.join(platform::CORE).display(),
            opts.dir.display()
        );
    }
    Ok(())
}

fn entry() -> Result<ExitCode> {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    ui::init(&args);
    if args.iter().any(|s| s == "--help" || s == "-h") {
        args::help();
        return Ok(ExitCode::SUCCESS);
    }
    let tty = io::stdin().is_terminal() && io::stdout().is_terminal();
    let opts = match Args::parse(&args) {
        Ok(opts) if tty || opts.action != Action::Menu => opts,
        result => {
            if result.is_err() {
                ui::error(&t!("bad_args"));
            }
            args::help();
            return Ok(ExitCode::from(2));
        }
    };
    let platform = package::platform(env::consts::OS, env::consts::ARCH)?;
    if !elevate::is_elevated() {
        if !args.iter().any(|v| v == "--gh-proxy") && !opts.proxy.is_empty() {
            args.extend(["--gh-proxy".into(), opts.proxy]);
        }
        if !args.iter().any(|v| v == "--lang") {
            args.extend(["--lang".into(), rust_i18n::locale().to_string()]);
        }
        return elevate::run_elevated(&env::current_exe()?, args)
            .map_err(|_| anyhow::anyhow!(t!("elevate")));
    }
    let interactive = tty && !opts.yes;
    if opts.action == Action::Menu {
        return tui::run(opts, platform).map(|_| ExitCode::SUCCESS);
    }
    {
        println!(
            "{} v{} · {platform} ({})",
            t!("title"),
            env!("CARGO_PKG_VERSION"),
            service::init()
        );
        info(&t!("inspect"));
        service::discover(true);
        if service::init() == "-" {
            warn(&t!("unsupported_init"));
        }
        if opts.action == Action::Status {
            let app = Installation::inspect(&opts.dir, opts.service.as_deref(), false)?;
            summary(&app);
            if app.service.running && app.service.manages(&app.dir) {
                service::live(&app.dir, &app.old.nets);
            }
            return Ok(ExitCode::SUCCESS);
        }
        match perform(&opts, &platform, interactive) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(e) if e.is::<Back>() => Ok(ExitCode::FAILURE),
            Err(e) => {
                warn(&format!("{} \"{}\"", t!("suggest"), opts.dir.display()));
                Err(e)
            }
        }
    }
}

fn main() -> ExitCode {
    if let Some(success) = jobs::entry() {
        return if success {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    match entry() {
        Ok(code) => code,
        Err(e) => {
            ui::report(&e);
            ExitCode::FAILURE
        }
    }
}
