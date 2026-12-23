//! Interactive and scripted installs share the same preflight, plan and transaction.
rust_i18n::i18n!("locales", fallback = "en");

mod args;
mod elevate;
mod install;
mod legacy;
mod manage;
mod network;
mod package;
mod platform;
mod service;
mod ui;

use anyhow::{Result, bail, ensure};
use args::{Action, Args};
use install::Installation;
use package::{Package, Source};
use rust_i18n::t;
use std::{
    env, fs,
    io::{self, IsTerminal},
    process::ExitCode,
};
use ui::{Back, confirm, info, input, select, warn};

fn proxy(opts: &mut Args) -> Result<()> {
    warn(&t!("trust"));
    opts.proxy = input(&t!("prefix"), "")?;
    Ok(())
}

fn channel(opts: &mut Args, platform: &str) -> Result<Package> {
    let mut source = None;
    loop {
        let choice = match source.take() {
            Some(s) => s,
            None => match select(
                &t!("channel"),
                &[
                    &t!("release"),
                    &t!("nightly"),
                    &t!("prerelease"),
                    &t!("tag"),
                    &t!("local"),
                ],
                0,
            )? {
                0 => Source::Release,
                1 => Source::Nightly,
                2 => Source::Prerelease,
                3 => Source::Tag(input(&t!("tag"), "")?),
                _ => {
                    let path = input(&t!("local"), "")?;
                    if path.contains("://") {
                        Source::Url(path)
                    } else {
                        Source::File(path.into())
                    }
                }
            },
        };
        match package::resolve(&choice, platform, &opts.proxy, true) {
            Ok(p) => return Ok(p),
            Err(e) if e.is::<Back>() => continue,
            Err(e) => {
                ui::report(&e);
                match ui::menu(
                    &t!("pick"),
                    &[&t!("retry"), &t!("proxy"), &t!("tag"), &t!("cancel")],
                    0,
                )? {
                    0 => source = Some(choice),
                    1 => {
                        proxy(opts)?;
                        source = Some(choice);
                    }
                    2 => source = Some(Source::Tag(input(&t!("tag"), "")?)),
                    _ => bail!(Back),
                }
            }
        }
    }
}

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

fn alongside(opts: &mut Args) -> Result<()> {
    let name = input(&t!("name"), &format!("{}-2", service::DEFAULT))?;
    service::validate_name(&name)?;
    let dir = input(&t!("directory"), &format!("{}2", opts.dir.display()))?;
    ensure!(
        opts.dir != std::path::Path::new(&dir)
            && name != opts.service.as_deref().unwrap_or(service::DEFAULT),
        t!("dir_error")
    );
    opts.dir = dir.into();
    opts.service = Some(name);
    Ok(())
}

fn perform(opts: &mut Args, platform: &str, interactive: bool, independent: bool) -> Result<()> {
    let menu = opts.action == Action::Menu;
    let mut action = opts.action;
    let mut networks = false;
    let mut files = opts.files_only;
    if independent {
        action = Action::Install;
    } else if menu {
        let current = Installation::inspect(&opts.dir, opts.service.as_deref(), false)?;
        summary(&current);
        if current.record.is_some()
            && current.service.running
            && current.service.belongs(&current.dir)
        {
            service::live(&current.dir, &current.old.nets);
        }
        let existing = current.record.is_some() || current.conflict();
        let mut keys = if existing {
            vec!["update"]
        } else {
            vec!["install", "files"]
        };
        if existing {
            if !current.files_only {
                keys.push("manage");
            }
            keys.extend(["standalone", "remove"]);
        }
        keys.extend(["language", "proxy", "exit"]);
        let labels = keys.iter().map(|k| t!(*k).into_owned()).collect::<Vec<_>>();
        let choice = ui::menu(
            &t!("pick"),
            &labels.iter().map(String::as_str).collect::<Vec<_>>(),
            0,
        )?;
        match keys[choice] {
            "language" => {
                ui::switch()?;
                bail!(Back)
            }
            "proxy" => {
                proxy(opts)?;
                bail!(Back)
            }
            "exit" => return Ok(()),
            "remove" => action = Action::Uninstall,
            "standalone" => {
                alongside(opts)?;
                action = Action::Install;
            }
            "manage" => {
                networks = true;
                action = Action::Update;
            }
            "update" => action = Action::Update,
            _ => {
                files = keys[choice] == "files";
                action = Action::Install;
                opts.dir = input(&t!("directory"), &opts.dir.display().to_string())?.into();
            }
        }
    }
    let free = platform::check_dir(&opts.dir)?;
    println!(
        "{}: {} ({:.1} GiB)",
        t!("directory"),
        opts.dir.display(),
        free as f64 / 1073741824.
    );
    let lock = platform::lock(&opts.dir)?;
    let mut app = Installation::inspect(&opts.dir, opts.service.as_deref(), files)?;
    let _service_lock = if app.files_only {
        None
    } else {
        Some(platform::service_lock(&app.service.name)?)
    };
    if independent {
        ensure!(app.record.is_none() && !app.conflict(), t!("conflict"));
    }
    if !menu && action != Action::Uninstall {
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
        if menu && action != Action::Uninstall {
            summary(&app);
            match ui::menu(
                &t!("conflict"),
                &[
                    &t!("take"),
                    &t!("standalone"),
                    &t!("replace"),
                    &t!("cancel"),
                ],
                0,
            )? {
                0 => action = Action::Update,
                1 => {
                    drop(lock);
                    drop(_service_lock);
                    alongside(opts)?;
                    return perform(opts, platform, true, true);
                }
                2 => {
                    action = Action::Install;
                    app.replace = true;
                }
                _ => bail!(Back),
            }
        } else if !menu && !opts.takeover {
            bail!("{} {}2", t!("collision"), opts.dir.display());
        }
        if interactive {
            if app.replace {
                info(&t!("replace"));
            }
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
        let purge = if menu {
            match ui::menu(
                &t!("remove"),
                &[&t!("archive"), &t!("purge"), &t!("cancel")],
                0,
            )? {
                0 => false,
                1 => true,
                _ => bail!(Back),
            }
        } else {
            if interactive {
                ensure!(confirm(&t!("confirm"), false)?, Back);
            }
            opts.purge
        };
        if purge && interactive {
            ensure!(confirm(&t!("sure"), false)?, Back);
        }
        app.uninstall(purge)?;
        drop(lock);
        fs::remove_file(opts.dir.join(platform::LOCK))?;
        let _ = fs::remove_dir(&opts.dir);
        ui::success(&t!("complete"));
        return Ok(());
    }
    let mut plan = app.plan()?;
    if networks && !app.takeover {
        return manage::manage(&mut app, &mut plan, false);
    }
    if !opts.proxy.is_empty() {
        warn(&t!("trust"));
    }
    let pkg = if menu {
        channel(opts, platform)?
    } else {
        package::resolve(
            &opts.source.clone().unwrap_or_default(),
            platform,
            &opts.proxy,
            interactive,
        )?
    };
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
    let mut adopt = opts.defaults;
    if menu && !app.files_only {
        if action == Action::Install {
            plan.join()?;
        } else {
            if networks || select(&t!("update"), &[&t!("keep"), &t!("edit_now")], 0)? == 1 {
                manage::manage(&mut app, &mut plan, true)?;
            }
            adopt = select(&t!("defaults"), &[&t!("pin"), &t!("adopt")], 0)? == 1;
        }
    } else {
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
    if adopt {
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
    loop {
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
            if menu && !app.files_only {
                manage::manage(&mut app, &mut plan, true)?;
                continue;
            }
            bail!(Back);
        }
        match app.apply(&plan, Some(&pkg), true) {
            Ok(()) => break,
            Err(e) if menu && e.to_string().starts_with(t!("check").as_ref()) => {
                ui::report(&e);
                select(&t!("update"), &[&t!("fix")], 0)?;
                manage::manage(&mut app, &mut plan, true)?;
            }
            Err(e) => return Err(e),
        }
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

fn choose_installation(
    opts: &mut Args,
    mut found: Vec<(String, std::path::PathBuf)>,
) -> Result<()> {
    let target = opts.service.as_deref().unwrap_or(service::DEFAULT);
    found.retain(|(name, dir)| dir != &opts.dir && name != target);
    if found.is_empty() {
        return Ok(());
    }
    found.insert(0, (target.into(), opts.dir.clone()));
    let labels = found
        .iter()
        .map(|(name, dir)| {
            let version = install::read_record(dir)
                .ok()
                .flatten()
                .map(|r| format!("{} {}", r.channel, r.version))
                .unwrap_or_default();
            format!("{name}  {}  {version}", dir.display())
        })
        .collect::<Vec<_>>();
    let index = select(
        &t!("choose_install"),
        &labels.iter().map(String::as_str).collect::<Vec<_>>(),
        0,
    )?;
    if index != 0 {
        let (name, dir) = found.swap_remove(index);
        opts.dir = dir;
        opts.service = Some(name);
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
    let mut opts = match Args::parse(&args) {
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
    loop {
        println!(
            "{} v{} · {platform} ({})",
            t!("title"),
            env!("CARGO_PKG_VERSION"),
            service::init()
        );
        info(&t!("inspect"));
        let found = service::discover();
        if opts.action == Action::Menu
            && let Err(error) = choose_installation(&mut opts, found)
        {
            if error.is::<Back>() {
                return Ok(ExitCode::SUCCESS);
            }
            return Err(error);
        }
        if service::init() == "-" {
            warn(&t!("unsupported_init"));
        }
        if opts.action == Action::Status {
            let app = Installation::inspect(&opts.dir, opts.service.as_deref(), false)?;
            summary(&app);
            if app.service.running && app.service.belongs(&app.dir) {
                service::live(&app.dir, &app.old.nets);
            }
            return Ok(ExitCode::SUCCESS);
        }
        let mut attempt = opts.clone();
        let result = perform(&mut attempt, &platform, interactive, false);
        opts.proxy = attempt.proxy;
        match result {
            Ok(()) => {
                if !opts.elevated
                    || !interactive
                    || ui::menu(&t!("pick"), &[&t!("exit"), &t!("again")], 0)? == 0
                {
                    return Ok(ExitCode::SUCCESS);
                }
                opts.action = Action::Menu;
            }
            Err(e) if e.is::<Back>() => {
                if opts.action != Action::Menu {
                    return Ok(ExitCode::FAILURE);
                }
            }
            Err(e) => {
                if !interactive {
                    warn(&format!("{} \"{}\"", t!("suggest"), opts.dir.display()));
                    return Err(e);
                }
                ui::report(&e);
                match ui::menu(&t!("pick"), &[&t!("menu"), &t!("retry"), &t!("exit")], 0)? {
                    0 => opts.action = Action::Menu,
                    1 => {}
                    _ => return Ok(ExitCode::FAILURE),
                }
            }
        }
    }
}

fn main() -> ExitCode {
    match entry() {
        Ok(code) => code,
        Err(e) => {
            ui::report(&e);
            ExitCode::FAILURE
        }
    }
}
