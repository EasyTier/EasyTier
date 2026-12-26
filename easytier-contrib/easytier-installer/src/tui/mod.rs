//! Editing never owns the transaction locks. Only an accepted local job can
//! change the installation. Observations never replace the reviewed snapshot.
mod follow;
mod form;
mod terminal;
mod view;
use crate::{
    Args,
    draft::{Change, Draft},
    install::Installation,
    jobs::{self, Run},
    live::Monitor,
    network::Network,
    package::{self, Package, Source},
    platform, service, ui,
};
use anyhow::{Context, Result, bail, ensure};
use crossterm::event::KeyCode::{self, *};
use form::Editor;
use rust_i18n::t;
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver},
    thread,
};
use terminal::{Field, Input, Screen, Size, clean};

fn tr(key: &str) -> String {
    t!(key).into_owned()
}
fn labels(keys: &[&str]) -> Vec<String> {
    keys.iter().map(|key| tr(key)).collect()
}
fn shift(i: &mut usize, n: usize, delta: isize) {
    *i = (*i as isize + delta).rem_euclid(n.max(1) as isize) as usize;
}
fn direction(key: KeyCode) -> isize {
    match key {
        Up | Char('k') => -1,
        Down | Char('j') => 1,
        _ => 0,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Home,
    Networks,
    Form,
    Versions,
    Review,
    Remove,
}

#[derive(Clone, Copy, PartialEq)]
enum Prompt {
    More(usize),
    Language,
    Switch,
    Conflict,
    Take(bool),
    Join,
    Server,
    Row,
    Delete,
    PurgeRow,
    Duplicate,
    EmptySecret,
    DropForm,
    Quit,
    Reload,
    Leave,
    Apply,
    ConfirmRemove,
    Purge,
    Version,
    MissingHash,
    Pre,
    Defaults,
    History,
    Info,
    RemoveExternal,
}
struct Popup {
    kind: Prompt,
    title: String,
    items: Vec<String>,
    index: usize,
    offset: usize,
    last_page: usize,
}
#[derive(Clone, Copy, PartialEq)]
enum Edit {
    Network,
    Directory(bool),
    Alongside,
    Proxy,
    Server,
    Tag,
    File,
    Url,
}

enum Metadata {
    List(Vec<(String, String)>),
    Ready(Package),
}
struct State {
    app: Installation,
    draft: Draft,
    monitor: Monitor,
    free: u64,
    platform: String,
    proxy: String,
    targets: Vec<(String, PathBuf)>,
    other: Vec<String>,
    page: Page,
    previous: Page,
    home: usize,
    table: bool,
    row: usize,
    tool: usize,
    editor: Option<Editor>,
    editing: Option<usize>,
    candidate: Option<Network>,
    input: Option<(Edit, Field)>,
    popups: Vec<Popup>,
    message: String,
    alongside: Option<String>,
    channel: usize,
    lookup: Option<Receiver<Result<Metadata>>>,
    releases: Vec<(String, String)>,
    version: Option<Package>,
    change: usize,
    button: usize,
    scroll: usize,
    purge: bool,
    history: Vec<Run>,
    outcome: Option<Outcome>,
    size: Size,
}
enum Outcome {
    Quit,
    Show(String),
    Submit(Option<bool>),
    Reload(PathBuf, Option<String>),
}

fn inspect(dir: &std::path::Path, name: Option<&str>, files: bool) -> Result<(Installation, u64)> {
    let free = platform::check_dir(dir)?;
    let app = Installation::inspect(dir, name, files)?;
    ensure!(
        !app.old.nets.windows(2).any(|n| n[0].file == n[1].file),
        t!("duplicate")
    );
    ensure!(
        !app.files_only || !app.service.registered || !app.service.belongs(dir),
        t!("conflict")
    );
    Ok((app, free))
}

impl State {
    fn new(opts: &Args, platform: String, history: Vec<Run>) -> Result<Self> {
        let (mut targets, other) = service::discover(false);
        for run in &history {
            let entry = (run.service.clone(), run.dir.clone());
            if run.dir.join(platform::RECORD).is_file() && !targets.contains(&entry) {
                targets.push(entry);
            }
        }
        let default = (
            opts.service
                .clone()
                .unwrap_or_else(|| service::DEFAULT.into()),
            opts.dir.clone(),
        );
        targets.retain(|v| *v != default);
        targets.insert(0, default);
        let (app, free) = inspect(&opts.dir, opts.service.as_deref(), false)?;
        let draft = Draft::new(app.old.clone());
        let monitor = Monitor::new(&app);
        let mut s = Self {
            app,
            free,
            draft,
            monitor,
            targets,
            other,
            platform,
            proxy: opts.proxy.clone(),
            page: Page::Home,
            previous: Page::Home,
            home: 0,
            table: false,
            row: 0,
            tool: 0,
            editor: None,
            editing: None,
            candidate: None,
            input: None,
            popups: vec![],
            message: String::new(),
            alongside: None,
            channel: 0,
            lookup: None,
            releases: vec![],
            version: None,
            change: 0,
            button: 0,
            scroll: 0,
            purge: false,
            history,
            outcome: None,
            size: Size::Wide,
        };
        if s.targets.len() > 1 && opts.service.is_none() && opts.dir == platform::default_dir() {
            s.switch();
        }
        Ok(s)
    }
    fn popup(&mut self, kind: Prompt, title: String, items: Vec<String>) {
        self.popups.push(Popup {
            kind,
            title,
            items,
            index: 0,
            offset: 0,
            last_page: 0,
        });
    }
    fn ask(&mut self, kind: Prompt, title: String, yes: &str) {
        self.popup(kind, title, labels(&["cancel", yes]));
    }
    fn info(&mut self, title: &str, lines: Vec<String>) {
        self.popup(Prompt::Info, tr(title), lines);
    }
    fn field(&mut self, kind: Edit, label: &str, value: String, hidden: bool) {
        self.input = Some((kind, Field::new(tr(label), value, hidden)));
    }
    fn switch(&mut self) {
        let items = self
            .targets
            .iter()
            .map(|(name, path)| format!("{name}   {}", path.display()))
            .collect();
        self.popup(Prompt::Switch, tr("choose_install"), items);
    }
    fn changes(&self) -> Vec<Change> {
        let mut changes = self.draft.changes();
        if self.draft.package.is_some() {
            changes[0].lines.push(format!(
                "{}   {}",
                self.platform,
                if self.app.files_only {
                    tr("files_short")
                } else {
                    self.app.service.name.clone()
                }
            ));
            if !self.app.files_only {
                changes[0].lines.push(format!(
                    "{}   {}",
                    tr("networks"),
                    self.draft.plan.nets.len()
                ));
                changes[0].lines.push(format!(
                    "{}   {}",
                    tr("draft_server"),
                    service::masked(self.draft.plan.server.as_deref())
                ));
            }
        }
        if self.app.takeover && self.draft.package.is_some() {
            let lines = &mut changes[0].lines;
            lines.push(tr(if self.app.replace { "replace" } else { "take" }));
            if self.app.legacy.is_some() {
                lines.push(tr("old_script"));
            }
            if let Some(imported) = &self.app.imported {
                lines.extend(imported.keys().map(|p| p.display().to_string()));
            }
            lines.extend(self.app.removals().iter().map(|p| p.display().to_string()));
        }
        changes
    }
    fn installed(&self) -> bool {
        self.app.record.is_some() && !self.app.conflict()
            || self.draft.package.is_some()
            || !self.draft.changes().is_empty()
    }
    fn actions(&self) -> Vec<&'static str> {
        let mut keys = vec![];
        if self.installed() {
            if !self.app.files_only {
                keys.push("manage");
            }
            keys.extend(["upgrade", "review"]);
        } else {
            if service::init() != "-" {
                keys.push("install_service");
            }
            keys.push("files_short");
        }
        keys.extend([
            "history",
            "preflight",
            "switch_target",
            "along",
            "proxy_short",
            "language",
        ]);
        if self.app.record.is_some() || self.app.conflict() {
            keys.push("uninstall");
        }
        keys.push("exit");
        keys
    }
    fn compact(&self) -> bool {
        self.size != Size::Wide
    }
    fn bar(&self) -> Vec<&'static str> {
        let mut items = self.actions();
        if self.compact() {
            items.truncate(if self.installed() && !self.app.files_only {
                3
            } else if items[0] == "files_short" {
                1
            } else {
                2
            });
            if items.len() == 3 {
                items.swap(1, 2);
            }
            items.push("more_actions");
        }
        items
    }
    fn quit(&mut self) {
        if !self.changes().is_empty()
            || self.input.is_some()
            || self.editor.as_ref().is_some_and(Editor::dirty)
        {
            let mut items = vec![tr("continue_edit")];
            if self.editor.is_none() && self.input.is_none() && !self.changes().is_empty() {
                items.push(tr("review"));
            }
            items.push(tr("discard_exit"));
            self.popup(Prompt::Quit, tr("unsaved"), items);
        } else {
            self.outcome = Some(Outcome::Quit);
        }
    }
    fn home(&mut self) {
        self.page = Page::Home;
        self.home = 0;
        self.table = false;
        self.scroll = 0;
        self.version = None;
        self.lookup = None;
        self.editor = None;
        self.input = None;
        self.popups.clear();
    }
    fn review(&mut self) -> Result<()> {
        ensure!(!self.changes().is_empty(), t!("nothing_pending"));
        if self.page != Page::Review {
            self.previous = self.page;
        }
        self.page = Page::Review;
        self.change = 0;
        self.button = 0;
        self.scroll = 0;
        self.lookup = None;
        Ok(())
    }
    fn networks(&mut self) {
        self.page = Page::Networks;
        self.table = !self.draft.plan.nets.is_empty();
        self.tool = 0;
        self.row = self.row.min(self.draft.plan.nets.len().saturating_sub(1));
    }
    fn action(&mut self, key: &str) -> Result<()> {
        if matches!(key, "switch_target" | "along" | "uninstall") && !self.changes().is_empty() {
            self.ask(Prompt::Leave, tr("resolve_first"), "discard_reload");
            return Ok(());
        }
        match key {
            "exit" => self.quit(),
            "manage" => self.networks(),
            "review" => self.review()?,
            "upgrade" => {
                self.page = Page::Versions;
                self.channel = 0;
            }
            "install_service" | "files_short" => {
                self.alongside = None;
                self.field(
                    Edit::Directory(key == "files_short"),
                    "directory",
                    self.app.dir.display().to_string(),
                    false,
                );
            }
            "more_actions" => self.popup(
                Prompt::More(self.bar().len() - 1),
                tr(key),
                labels(&self.actions()[self.bar().len() - 1..]),
            ),
            "along" => self.field(
                Edit::Alongside,
                "name",
                format!("{}-2", self.app.service.name),
                false,
            ),
            "language" => {
                self.popup(Prompt::Language, tr(key), labels(&["chinese", "english"]));
                self.popups.last_mut().unwrap().index = usize::from(&*rust_i18n::locale() == "en");
            }
            "proxy_short" => self.field(Edit::Proxy, "prefix", String::new(), true),
            "preflight" => self.info(key, self.preflight()),
            "switch_target" => self.switch(),
            "history" => {
                self.history = jobs::history()?;
                ensure!(!self.history.is_empty(), t!("nothing"));
                self.popup(
                    Prompt::History,
                    tr(key),
                    self.history.iter().map(follow::label).collect(),
                );
            }
            "uninstall" => {
                ensure!(
                    self.app.files_only
                        || !self.app.service.registered
                        || self.app.service.belongs(&self.app.dir),
                    t!("external")
                );
                if self.app.conflict() {
                    self.ask(Prompt::RemoveExternal, tr("take_confirm"), "uninstall")
                } else {
                    self.remove();
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn remove(&mut self) {
        self.page = Page::Remove;
        self.scroll = 0;
        self.purge = false;
    }
    fn edit(&mut self, index: Option<usize>) {
        self.editing = index;
        self.editor = Some(Editor::new(index.map(|i| &self.draft.plan.nets[i])));
        self.page = Page::Form;
    }
    fn stage(&mut self, net: Network) {
        let nets = &mut self.draft.plan.nets;
        if let Some(i) = self.editing {
            nets[i] = net;
            self.row = i;
        } else {
            self.row = nets.len();
            nets.push(net);
        }
        self.editor = None;
        self.networks();
        self.message = tr("staged");
    }
    fn form_action(&mut self, action: form::Action) {
        match action {
            form::Action::Stay => {}
            form::Action::Cancel => {
                if self.editor.as_ref().unwrap().dirty() {
                    self.ask(Prompt::DropForm, tr("unsaved"), "drop_form");
                } else {
                    self.editor = None;
                    self.networks();
                }
            }
            form::Action::Input(title, value, hidden) => {
                self.input = Some((Edit::Network, Field::new(title, value, hidden)))
            }
            form::Action::ConfirmEmpty => {
                self.ask(Prompt::EmptySecret, tr("net_empty_secret"), "yes")
            }
            form::Action::Stage(net) => {
                if self.draft.plan.nets.iter().enumerate().any(|(i, n)| {
                    Some(i) != self.editing && !self.draft.deleted(i) && n.name() == net.name()
                }) {
                    self.candidate = Some(*net);
                    self.ask(Prompt::Duplicate, tr("net_duplicate"), "yes");
                } else {
                    self.stage(*net)
                }
            }
        }
    }
    fn row_actions(&self) -> Vec<&'static str> {
        let net = &self.draft.plan.nets[self.row];
        if self.draft.deleted(self.row) {
            return vec!["restore_row", "live"];
        }
        let original = self.draft.original(&net.file);
        let toggled = original.is_some_and(|n| n.enabled != net.enabled);
        let mut actions = vec![
            "edit_row",
            if toggled {
                "undo_toggle"
            } else if net.enabled {
                "disable"
            } else {
                "enable"
            },
            if original.is_none() {
                "undo_add"
            } else {
                "delete"
            },
            "live",
        ];
        if toggled {
            actions.swap(0, 1);
        }
        actions
    }
    fn rows(&mut self) {
        if self.draft.plan.nets.is_empty() {
            self.edit(None);
        } else {
            self.popup(
                Prompt::Row,
                self.draft.plan.nets[self.row].name(),
                labels(&self.row_actions()),
            );
        }
    }
    fn choose_channel(&mut self) -> Result<()> {
        match self.channel {
            0 => self.lookup(Some(Source::Release))?,
            1 => self.lookup(Some(Source::Nightly))?,
            2 => self.lookup(None)?,
            3 => self.field(Edit::Tag, "tag", String::new(), false),
            4 => self.field(Edit::File, "local_zip", String::new(), false),
            5 => self.field(Edit::Url, "custom_url", String::new(), true),
            6 => self.action("proxy_short")?,
            _ => self.defaults(),
        }
        Ok(())
    }
    fn defaults(&mut self) {
        let keys = self.draft.defaults();
        if keys.is_empty() {
            self.message = tr("no_diff");
        } else {
            self.popup(Prompt::Defaults, tr("adopt"), keys);
        }
    }
    fn lookup(&mut self, source: Option<Source>) -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        ensure!(
            ACTIVE
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| (v < 3)
                    .then_some(v + 1))
                .is_ok(),
            t!("busy")
        );
        let platform = self.platform.clone();
        let proxy = self.proxy.clone();
        let pre = self.channel == 2;
        let (tx, rx) = mpsc::channel();
        self.lookup = Some(rx);
        thread::spawn(move || {
            let result = match source {
                None => package::prereleases(&proxy).map(Metadata::List),
                Some(s) => package::lookup(&s, &platform, &proxy, None).map(|mut p| {
                    if pre {
                        p.channel = "prerelease".into();
                    }
                    Metadata::Ready(p)
                }),
            };
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(result);
        });
        Ok(())
    }
    fn poll(&mut self, height: u16) {
        let start = self.row.saturating_sub(usize::from(height) / 2);
        let nets = &self.draft.plan.nets;
        let visible = std::iter::once(self.row)
            .chain(start..nets.len().min(start + usize::from(height)))
            .filter_map(|i| {
                let file = &nets.get(i)?.file;
                self.app.old.nets.iter().position(|n| &n.file == file)
            })
            .collect::<Vec<_>>();
        self.monitor.tick(&self.app, &visible);
        if !self.popups.is_empty() {
            return;
        }
        let Some(result) = self.lookup.as_ref().and_then(|rx| rx.try_recv().ok()) else {
            return;
        };
        self.lookup = None;
        match result {
            Ok(Metadata::List(items)) => {
                self.releases = items;
                self.popup(
                    Prompt::Pre,
                    tr("prerelease"),
                    self.releases
                        .iter()
                        .map(|(tag, date)| format!("{tag}  {date}"))
                        .collect(),
                );
            }
            Ok(Metadata::Ready(pkg)) => {
                let mut title = format!("{}  {}  {}", pkg.channel, pkg.version, pkg.built);
                if pkg.version != pkg.asset {
                    title.push_str(&format!("\n{}", pkg.asset));
                }
                if let Some(hash) = &pkg.sha256 {
                    title.push_str(&format!("\nSHA256  {hash}"));
                }
                if pkg.channel == "file" || pkg.sha256.is_none() {
                    title.push_str(&format!("\n! {}", tr("draft_unverified")));
                }
                let same = pkg.channel == "nightly"
                    && self
                        .app
                        .record
                        .as_ref()
                        .is_some_and(|r| Some(&r.sha256) == pkg.sha256.as_ref());
                if same {
                    title.push_str(&format!("\n{}", tr("same")));
                }
                if !self.proxy.is_empty() && !matches!(pkg.channel.as_str(), "file" | "url") {
                    title.push_str(&format!("\n! {}", tr("trust")));
                }
                self.version = Some(pkg);
                self.ask(
                    Prompt::Version,
                    title,
                    if same { "reinstall" } else { "use_version" },
                );
            }
            Err(e) => self.message = safe_error(&e),
        }
    }
    fn use_package(&mut self) {
        self.draft.package = self.version.take();
        self.home();
        if self.app.files_only {
            let _ = self.review();
        } else if (self.app.record.is_none() && !self.app.takeover || self.app.replace)
            && self.draft.plan.nets.is_empty()
        {
            self.popup(
                Prompt::Join,
                tr("join"),
                labels(&["local_net", "remote", "empty"]),
            );
        } else {
            self.message = tr("staged");
        }
    }
    fn accept(&mut self, kind: Edit, value: String) -> Result<()> {
        match kind {
            Edit::Network => {
                let action = self.editor.as_mut().unwrap().input(value)?;
                self.form_action(action);
            }
            Edit::Alongside => {
                service::validate_name(&value)?;
                ensure!(
                    !value.eq_ignore_ascii_case(&self.app.service.name),
                    t!("invalid_service")
                );
                self.alongside = Some(value);
                self.field(
                    Edit::Directory(false),
                    "directory",
                    format!("{}2", self.app.dir.display()),
                    false,
                );
            }
            Edit::Directory(files) => {
                let path = PathBuf::from(value);
                let name = self.alongside.as_ref().unwrap_or(&self.app.service.name);
                let (app, free) = inspect(&path, Some(name), files)?;
                if self.alongside.is_some() {
                    ensure!(
                        path != self.app.dir && !app.conflict() && app.record.is_none(),
                        t!("conflict")
                    );
                }
                self.draft = Draft::new(app.old.clone());
                self.monitor = Monitor::new(&app);
                self.app = app;
                self.free = free;
                self.home();
                self.row = 0;
                if self.app.conflict() {
                    self.popup(
                        Prompt::Conflict,
                        format!(
                            "{}\n{}   {}",
                            tr("conflict"),
                            self.app.service.name,
                            self.app.dir.display()
                        ),
                        labels(&["cancel", "along", "take", "replace", "uninstall"]),
                    );
                } else {
                    self.page = Page::Versions;
                    self.channel = 0;
                }
            }
            Edit::Proxy => {
                if !value.is_empty() {
                    ensure!(
                        url::Url::parse(&value)
                            .is_ok_and(|v| matches!(v.scheme(), "http" | "https") && v.has_host()),
                        t!("pkg_url")
                    );
                }
                self.proxy = value;
                self.message = tr("complete");
            }
            Edit::Server => {
                service::validate_server(&value)?;
                self.draft.plan.server = Some(value);
                self.networks();
            }
            Edit::Tag => self.lookup(Some(Source::Tag(value)))?,
            Edit::File => self.lookup(Some(Source::File(value.into())))?,
            Edit::Url => self.lookup(Some(Source::Url(value)))?,
        }
        Ok(())
    }

    fn choose(&mut self, p: Popup) -> Result<()> {
        use Prompt::*;
        let i = p.index;
        match p.kind {
            More(start) => self.action(self.actions()[start + i])?,
            Language => ui::switch(if i == 0 { "zh-CN" } else { "en" })?,
            Switch => {
                let (name, path) = self.targets[i].clone();
                self.outcome = Some(Outcome::Reload(path, Some(name)));
            }
            Conflict => match i {
                1 => self.action("along")?,
                2 | 3 => self.ask(
                    Take(i == 3),
                    format!(
                        "{}\n{}   {}",
                        tr(if i == 3 { "replace" } else { "take" }),
                        self.app.service.name,
                        self.app.dir.display()
                    ),
                    "yes",
                ),
                4 => self.action("uninstall")?,
                _ => {}
            },
            Take(replace) if i == 1 => {
                let mut app = self.app.clone();
                app.takeover = true;
                app.replace = replace;
                let plan = app.plan()?;
                ensure!(
                    plan.nets
                        .iter()
                        .map(|n| &n.file)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == plan.nets.len(),
                    t!("duplicate")
                );
                self.draft = Draft::new(plan);
                self.app = app;
                self.page = Page::Versions;
                self.channel = 0;
            }
            Join => match i {
                0 => self.edit(None),
                1 => self.field(Edit::Server, "server", String::new(), true),
                _ => self.review()?,
            },
            Server => {
                if i == 0 {
                    self.field(Edit::Server, "server", String::new(), true)
                } else {
                    self.draft.plan.server = None
                }
            }
            Row => match self.row_actions()[i] {
                "edit_row" => self.edit(Some(self.row)),
                "restore_row" => self.draft.restore(self.row),
                "delete" => self.popup(Delete, tr("delete"), labels(&["archive_net", "purge"])),
                "undo_add" => {
                    self.draft.delete(self.row, false);
                    self.networks();
                }
                "live" => self.info("live", self.details()),
                _ => {
                    let n = &mut self.draft.plan.nets[self.row];
                    n.enabled = !n.enabled;
                }
            },
            Delete if i == 0 => self.draft.delete(self.row, false),
            Delete => self.ask(PurgeRow, tr("sure"), "yes"),
            PurgeRow if i == 1 => self.draft.delete(self.row, true),
            Duplicate if i == 1 => {
                let n = self.candidate.take().unwrap();
                self.stage(n);
            }
            EmptySecret if i == 1 => self.editor.as_mut().unwrap().accept_empty(),
            DropForm if i == 1 => {
                self.editor = None;
                self.networks();
            }
            Quit if i + 1 == p.items.len() => self.outcome = Some(Outcome::Quit),
            Quit if i == 1 => {
                self.popups.clear();
                self.review()?;
            }
            Reload | Leave if i == 1 => self.reload(),
            Apply if i == 1 => self.outcome = Some(Outcome::Submit(None)),
            RemoveExternal if i == 1 => {
                self.app.takeover = true;
                self.remove();
            }
            ConfirmRemove if i == 1 => {
                if self.purge {
                    self.ask(Purge, tr("sure"), "yes");
                } else {
                    self.outcome = Some(Outcome::Submit(Some(false)));
                }
            }
            Purge if i == 1 => self.outcome = Some(Outcome::Submit(Some(true))),
            Version if i == 1 => {
                if self.version.as_ref().unwrap().sha256.is_none() {
                    self.ask(MissingHash, tr("pkg_nohash"), "pkg_skip");
                } else {
                    self.use_package()
                }
            }
            MissingHash if i == 1 => self.use_package(),
            Pre => self.lookup(Some(Source::Tag(self.releases[i].0.clone())))?,
            Defaults => {
                self.draft.toggle_default(i);
                self.popups.push(Popup {
                    items: self.draft.defaults(),
                    ..p
                });
            }
            History => self.outcome = Some(Outcome::Show(self.history[i].id.clone())),
            _ => {}
        }
        Ok(())
    }

    fn reload(&mut self) {
        self.outcome = Some(Outcome::Reload(
            self.app.dir.clone(),
            Some(self.app.service.name.clone()),
        ));
    }
    fn back(&mut self) {
        match self.page {
            Page::Home => self.quit(),
            Page::Review => {
                self.page = self.previous;
                self.scroll = 0;
            }
            Page::Form => self.form_action(form::Action::Cancel),
            _ => self.home(),
        }
    }
    fn network_tool(&mut self) -> Result<()> {
        match self.tool {
            0 => self.edit(None),
            1 => self.popup(
                Prompt::Server,
                format!(
                    "{}   {}",
                    tr("draft_server"),
                    service::masked(self.draft.plan.server.as_deref())
                ),
                labels(&["change", "remove_server"]),
            ),
            2 => self.review()?,
            _ => self.draft.plan.stop = !self.draft.plan.stop,
        }
        Ok(())
    }
    fn tools(&self) -> Vec<&'static str> {
        let mut keys = vec!["new", "draft_server", "review"];
        if self.draft.plan.server.is_none()
            && !self
                .draft
                .plan
                .nets
                .iter()
                .enumerate()
                .any(|(i, n)| n.enabled && !self.draft.deleted(i))
        {
            keys.push(if self.draft.plan.stop {
                "empty"
            } else {
                "draft_stop"
            });
        }
        keys
    }
    fn apply(&mut self) -> Result<()> {
        let plan = self.draft.materialize();
        ensure!(
            self.draft.package.is_some() || self.app.record.is_some() && !self.app.conflict(),
            t!("need_version")
        );
        ensure!(
            self.app.files_only || service::init() != "-",
            t!("unsupported_init")
        );
        let mut msg = format!(
            "{}   {}   {} {}\n{}",
            self.app.service.name,
            self.app.dir.display(),
            self.changes().len(),
            tr("pending_short"),
            self.risk()
        );
        let mut tcp = std::collections::BTreeSet::new();
        if plan
            .nets
            .iter()
            .filter(|n| n.enabled)
            .flat_map(Network::listeners)
            .filter(|s| s.starts_with("tcp://") && !s.ends_with(":0"))
            .any(|addr| !tcp.insert(addr))
        {
            msg.push_str(&format!("\n! {}", tr("tcp_shared")));
        }
        if plan.server.is_some() && !plan.nets.is_empty() {
            msg.push_str(&format!("\n! {}", tr("remote_notice")));
        }
        if !self.app.files_only
            && matches!(self.app.service.name.as_str(), "easytier" | "easytier-gui")
        {
            msg.push_str(&format!("\n! {}", tr("gui")));
        }
        self.ask(Prompt::Apply, msg, "apply");
        Ok(())
    }
    fn page_key(&mut self, k: KeyCode) -> Result<()> {
        let d = direction(k);
        let h = match k {
            Left | BackTab => -1,
            Right | Tab => 1,
            _ => 0,
        };
        let len = self.draft.plan.nets.len();
        match self.page {
            Page::Home | Page::Networks => {
                let home = self.page == Page::Home;
                let can_focus = self.installed() && !self.app.files_only && len > 0;
                if matches!(k, Tab | BackTab) || home && !self.compact() && h != 0 {
                    if can_focus {
                        self.table = !self.table;
                    } else if !home {
                        let n = self.tools().len();
                        shift(&mut self.tool, n, h);
                    }
                } else if self.table && can_focus {
                    if k == Enter {
                        if home {
                            self.networks();
                        } else {
                            self.rows();
                        }
                    } else if h != 0 {
                        self.table = false;
                    } else {
                        shift(&mut self.row, len, d);
                    }
                } else if home {
                    let bar = self.bar();
                    if k == Enter {
                        self.action(bar[self.home])?;
                    } else {
                        shift(&mut self.home, bar.len(), d + h);
                    }
                } else if k == Enter {
                    self.network_tool()?;
                } else {
                    let n = self.tools().len();
                    shift(&mut self.tool, n, d + h);
                }
            }
            Page::Form => {
                let action = self.editor.as_mut().unwrap().key(k)?;
                self.form_action(action);
            }
            Page::Versions => {
                if k == Enter {
                    if self.lookup.is_none() {
                        self.choose_channel()?;
                    }
                } else if d + h != 0 {
                    self.lookup = None;
                    self.version = None;
                    shift(&mut self.channel, 8, d + h);
                }
            }
            Page::Review => {
                let changes = self.changes();
                if d != 0 {
                    shift(&mut self.change, changes.len(), d);
                    self.scroll = 0;
                }
                if h != 0 {
                    shift(&mut self.button, 3, h);
                }
                if k == Enter {
                    match self.button {
                        0 => self.back(),
                        1 => {
                            self.draft.undo(&changes[self.change]);
                            self.row = self.row.min(self.draft.plan.nets.len().saturating_sub(1));
                            self.scroll = 0;
                            self.button = 0;
                            if self.changes().is_empty() {
                                self.home();
                            } else {
                                self.change = 0;
                            }
                        }
                        _ => self.apply()?,
                    }
                }
            }
            Page::Remove => {
                if d + h != 0 {
                    self.purge = !self.purge;
                    self.scroll = 0;
                }
                if k == Enter {
                    let msg = format!(
                        "{}  {}\n{}\n{}",
                        self.app.service.name,
                        self.app.dir.display(),
                        tr(if self.purge { "purge" } else { "archive" }),
                        tr("ssh_remove")
                    );
                    self.ask(Prompt::ConfirmRemove, msg, "uninstall");
                }
            }
        }
        Ok(())
    }
    fn handle(&mut self, event: Input) -> Result<()> {
        if matches!(event, Input::Resize) {
            self.button = 0;
            for p in &mut self.popups {
                p.index = 0;
                p.offset = 0;
            }
            return Ok(());
        }
        if self.size == Size::Tiny {
            if matches!(event, Input::Key(Char('q')) | Input::Interrupt)
                && self.changes().is_empty()
                && self.input.is_none()
                && self.editor.is_none()
            {
                self.outcome = Some(Outcome::Quit);
            }
            return Ok(());
        }
        if matches!(event, Input::Interrupt) {
            if self.popups.last().is_some_and(|p| p.kind == Prompt::Quit) {
                self.popups.pop();
            } else {
                self.quit();
            }
            return Ok(());
        }
        if let Input::Paste(s) = event {
            if self.popups.is_empty()
                && let Some((_, field)) = &mut self.input
            {
                field.insert(&s);
            }
            return Ok(());
        }
        let Input::Key(k) = event else { return Ok(()) };
        self.message.clear();
        if let Some(p) = self.popups.last_mut() {
            if matches!(k, PageUp | PageDown) && p.last_page > 0 {
                p.offset = if k == PageDown {
                    (p.offset + 4).min(p.last_page)
                } else {
                    p.offset.saturating_sub(4)
                };
                p.index = 0;
                return Ok(());
            }
            match k {
                Esc => {
                    self.popups.pop();
                }
                Enter if p.offset < p.last_page => {
                    p.offset = (p.offset + 4).min(p.last_page);
                    p.index = 0;
                }
                Enter => {
                    let p = self.popups.pop().unwrap();
                    self.choose(p)?;
                }
                Char('q') if p.kind != Prompt::Quit => self.quit(),
                _ => {
                    let d = match k {
                        Left | BackTab => -1,
                        Right | Tab => 1,
                        PageUp => -5,
                        PageDown => 5,
                        _ => direction(k),
                    };
                    shift(&mut p.index, p.items.len(), d);
                }
            }
            return Ok(());
        }
        if let Some((kind, field)) = &mut self.input {
            match k {
                Esc => {
                    if *kind == Edit::Network {
                        self.editor.as_mut().unwrap().cancel_input();
                    }
                    self.input = None;
                }
                Enter => {
                    let (kind, mut field) = self.input.take().unwrap();
                    if let Err(e) = self.accept(kind, field.text.clone()) {
                        if field.hidden {
                            field = Field::new(field.title, String::new(), true);
                        }
                        self.input = Some((kind, field));
                        return Err(e);
                    }
                }
                _ => field.key(k),
            }
            return Ok(());
        }
        match k {
            Esc => self.back(),
            Char('q') => self.quit(),
            Char('?') => self.info(
                "keys",
                labels(&[
                    "nav_help",
                    "edit_help",
                    "stage_help",
                    "peer_help",
                    "run_help",
                    "risk",
                ]),
            ),
            Char('r') => {
                self.monitor.refresh();
                self.message = tr("refreshing");
            }
            Char('a') if matches!(self.page, Page::Home | Page::Networks | Page::Versions) => {
                self.review()?
            }
            Char('n')
                if matches!(self.page, Page::Home | Page::Networks)
                    && self.installed()
                    && !self.app.files_only =>
            {
                self.edit(None)
            }
            PageDown => self.scroll += 4,
            PageUp => self.scroll = self.scroll.saturating_sub(4),
            _ => self.page_key(k)?,
        }
        Ok(())
    }
}

fn safe_error(e: &anyhow::Error) -> String {
    if e.is::<reqwest::Error>() {
        tr("pkg_http")
    } else if e.is::<std::io::Error>() && e.chain().count() == 1 {
        tr("io_error")
    } else {
        clean(&e.to_string())
    }
}

fn work(
    screen: &mut Screen,
    mut opts: Args,
    platform: String,
    last: &mut Option<Run>,
) -> Result<()> {
    let mut history = jobs::history()?;
    if let Some(run) = history.iter().find(|r| {
        r.active()
            && (r.dir == opts.dir
                || r.service == opts.service.as_deref().unwrap_or(service::DEFAULT))
    }) {
        if follow::watch(screen, &run.id, last)? {
            return Ok(());
        }
        history = jobs::history()?;
    }
    let mut state = State::new(&opts, platform.clone(), history)?;
    if state
        .history
        .iter()
        .any(|r| r.dir == opts.dir && matches!(r.state.as_str(), "job_unknown" | "job_recovery"))
    {
        state.info("history", vec![tr("check_history")]);
    }
    let mut height = 24;
    let mut layer = None;
    loop {
        state.poll(height);
        let current = (
            state.page,
            state.input.as_ref().map(|x| x.1.title.clone()),
            state.popups.last().map(|p| p.kind),
        );
        if layer.as_ref() != Some(&current) {
            screen.clear()?;
            layer = Some(current);
        }
        let (rect, input) = screen.next(|f| state.draw(f))?;
        height = rect.height;
        if let Err(e) = state.handle(input) {
            state.message = safe_error(&e);
        }
        let Some(action) = state.outcome.take() else {
            continue;
        };
        let reload = match action {
            Outcome::Quit => break,
            Outcome::Reload(dir, name) => Some((dir, name)),
            Outcome::Show(id) => {
                if follow::watch(screen, &id, last)? {
                    return Ok(());
                }
                None
            }
            Outcome::Submit(uninstall) => {
                state.monitor.pause();
                layer = None;
                state.button = 0;
                let plan = state.draft.materialize();
                let app = state.app.clone();
                let package = state.draft.package.clone();
                let (tx, rx) = mpsc::channel();
                thread::spawn(move || {
                    let _ = tx.send(jobs::submit(app, plan, package, uninstall));
                });
                let id = loop {
                    screen.next(|frame| view::notice(frame, &tr("handing_off")))?;
                    match rx.try_recv() {
                        Ok(result) => break result,
                        Err(mpsc::TryRecvError::Disconnected) => bail!(t!("job_rejected")),
                        _ => {}
                    }
                };
                match id {
                    Err(e) => {
                        state.ask(
                            Prompt::Reload,
                            format!("{}\n{}", safe_error(&e), tr("reload_help")),
                            "discard_reload",
                        );
                        None
                    }
                    Ok(id) => {
                        if follow::watch(screen, &id, last)? {
                            return Ok(());
                        }
                        if last.as_ref().is_some_and(|r| {
                            matches!(
                                r.state.as_str(),
                                "job_success" | "job_warning" | "job_unknown" | "job_recovery"
                            )
                        }) {
                            Some((state.app.dir.clone(), Some(state.app.service.name.clone())))
                        } else {
                            state.home();
                            state.history = jobs::history()?;
                            state.message = tr("retry_help");
                            None
                        }
                    }
                }
            }
        };
        if let Some((dir, service)) = reload {
            opts.dir = dir;
            opts.service = service;
            opts.proxy = state.proxy.clone();
            let mut history = jobs::history()?;
            if let Some(active) = history.iter().find(|r| {
                r.active() && (r.dir == opts.dir || Some(&r.service) == opts.service.as_ref())
            }) {
                if follow::watch(screen, &active.id, last)? {
                    return Ok(());
                }
                history = jobs::history()?;
            }
            state = State::new(&opts, platform.clone(), history)?;
        }
    }
    Ok(())
}

pub fn run(opts: Args, platform: String) -> Result<()> {
    let mut last = None;
    let result = {
        let mut screen = Screen::open().context(t!("no_terminal"))?;
        work(&mut screen, opts, platform, &mut last)
    };
    if let Some(run) = last {
        ui::info(&format!(
            "{}   {}   {}",
            follow::label(&run),
            tr("history"),
            clean(&run.path().display().to_string())
        ));
    }
    result
}
