use super::*;
use ratatui::{
    Frame,
    layout::{Constraint::*, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};
use terminal::fit;
use unicode_width::UnicodeWidthStr;

pub(super) fn accent() -> Style {
    if std::env::var_os("NO_COLOR").is_some() {
        Style::default()
    } else {
        Style::default().fg(Color::Cyan)
    }
}
fn focus() -> Style {
    accent().add_modifier(Modifier::REVERSED | Modifier::BOLD)
}
pub(super) fn text(f: &mut Frame, area: Rect, s: &str) {
    f.render_widget(Paragraph::new(fit(s, area.width.into())), area);
}
pub(super) fn panel(f: &mut Frame, area: Rect, title: &str) -> Rect {
    let b = Block::default()
        .borders(Borders::ALL)
        .title(fit(title, area.width.saturating_sub(2).into()))
        .border_style(accent());
    let inner = b.inner(area);
    f.render_widget(b, area);
    inner
}
pub(super) fn notice(f: &mut Frame, msg: &str) {
    let area = f.area();
    f.render_widget(Paragraph::new(clean(msg)).wrap(Wrap { trim: false }), area);
}
pub(super) fn lines(
    f: &mut Frame,
    area: Rect,
    items: &[String],
    selected: Option<usize>,
    offset: usize,
) {
    let height = usize::from(area.height);
    let start = selected
        .map_or(offset, |i| i.saturating_sub(height / 2))
        .min(items.len().saturating_sub(height));
    for (i, row) in items.iter().enumerate().skip(start).take(height) {
        let active = Some(i) == selected;
        let prefix = if active {
            "> "
        } else if selected.is_some() {
            "  "
        } else {
            ""
        };
        let line = fit(&format!("{prefix}{row}"), area.width.into());
        let style = if active { focus() } else { Style::default() };
        f.render_widget(
            Paragraph::new(line).style(style),
            Rect::new(area.x, area.y + (i - start) as u16, area.width, 1),
        );
    }
}
fn buttons(f: &mut Frame, area: Rect, items: &[String], selected: Option<usize>) {
    let cells = Layout::horizontal(vec![Fill(1); items.len()]).split(area);
    for (i, s) in items.iter().enumerate() {
        let active = Some(i) == selected;
        let cell = cells[i];
        let label = fit(
            &format!("{} {s}", if active { ">" } else { " " }),
            cell.width.into(),
        );
        f.render_widget(
            Paragraph::new(label).style(if active { focus() } else { accent() }),
            cell,
        );
    }
}
fn center(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}
pub(super) fn wrap(items: &[String], w: u16) -> Vec<String> {
    use unicode_segmentation::UnicodeSegmentation;
    let mut out = vec![];
    for item in items {
        for segment in item.split('\n') {
            let mut line = String::new();
            let mut used = 0;
            for g in clean(segment).graphemes(true) {
                if used + g.width() > w as usize {
                    out.push(line);
                    line = String::new();
                    used = 0;
                }
                line.push_str(g);
                used += g.width();
            }
            out.push(line);
        }
    }
    out
}
pub(super) fn popup(
    f: &mut Frame,
    title: &str,
    items: &[String],
    selected: usize,
    offset: usize,
) -> usize {
    let area = f.area();
    let width = area.width.saturating_sub(4).min(92);
    let head = wrap(&[title.into()], width.saturating_sub(2));
    let height = (head.len() + items.len() + 4).min(area.height.saturating_sub(2) as usize) as u16;
    let rect = center(area, width, height);
    f.render_widget(Clear, Rect::new(area.x, rect.y, area.width, rect.height));
    let inside = panel(
        f,
        rect,
        &format!(" EasyTier   {}/{} ", selected + 1, items.len()),
    );

    let [top, list] = Layout::vertical([
        Length((head.len() as u16 + 1).min(inside.height.saturating_sub(3))),
        Min(1),
    ])
    .areas(inside);
    let last = head.len().saturating_sub(top.height.into());
    lines(f, top, &head, None, offset.min(last));
    if offset < last {
        text(f, list, &tr("next_page"));
    } else {
        lines(f, list, items, Some(selected), 0);
    }
    last
}

impl State {
    fn status(&self) -> String {
        let svc = &self.monitor.service;
        let state = if self.app.files_only {
            "files_short"
        } else if !self.monitor.known() {
            "unknown"
        } else if !svc.registered {
            "not_installed"
        } else if svc.running {
            "running"
        } else {
            "stopped"
        };
        let pid = self
            .monitor
            .pid
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into());
        let version = self
            .app
            .record
            .as_ref()
            .map(|r| format!("v{} ({})", r.version, r.channel))
            .unwrap_or_default();
        format!(
            "{}   {}   {version}   PID {pid:<7} {} {}",
            svc.name,
            tr(state),
            tr("auto_short"),
            tr(if svc.auto { "yes" } else { "no" })
        )
    }
    pub(super) fn preflight(&self) -> Vec<String> {
        let mut list = vec![
            format!(
                "{}   {}   {:.1} GiB {}",
                tr("preflight"),
                self.app.dir.display(),
                self.free as f64 / 1073741824.,
                tr("free")
            ),
            self.status(),
            format!(
                "{}   {}   {}",
                self.platform,
                service::init(),
                tr("privileged")
            ),
        ];
        if self.app.conflict() {
            list.push(tr("conflict"));
        }
        if self.app.legacy.is_some() {
            list.push(tr("old_script"));
        }
        if service::init() == "-" {
            list.push(tr("unsupported_init"));
        }
        let other = self
            .other
            .iter()
            .filter(|v| **v != self.app.service.name)
            .cloned()
            .collect::<Vec<_>>();
        if !other.is_empty() {
            list.push(format!("{}   {}", tr("other"), other.join(", ")));
        }
        if !self.proxy.is_empty() {
            list.push(tr("trust"));
        }
        list
    }
    pub(super) fn risk(&self) -> String {
        tr(if self.app.files_only {
            "files_short"
        } else if self.draft.materialize().stop {
            "stop_risk"
        } else {
            "risk"
        })
    }
    fn live_values(&self, net: &Network) -> (String, String) {
        let old = self.app.old.nets.iter().find(|n| n.file == net.file);
        let state = match old {
            None => "not_created",
            Some(old) if !old.enabled => "disabled",
            Some(_) if !self.monitor.known() => "unknown",
            Some(_) if !self.monitor.service.running => "stopped",
            _ => "rpc_unknown",
        };
        if state == "rpc_unknown"
            && let Some(sample) = self.monitor.sample(&net.file)
        {
            let peers = sample.peers.map_or_else(
                || tr("rpc_unknown"),
                |n| format!("{n} {}", tr(if n == 1 { "one_peer" } else { "peers" })),
            );
            return (
                if sample.ip.is_empty() {
                    "-".to_owned()
                } else {
                    sample.ip.clone()
                },
                if sample.stale {
                    format!("{} {peers}", tr("stale"))
                } else {
                    peers
                },
            );
        }
        ("-".into(), tr(state))
    }
    pub(super) fn details(&self) -> Vec<String> {
        let Some(net) = self.draft.plan.nets.get(self.row) else {
            return vec![tr("form_stage_hint")];
        };
        let (ip, peers) = self.live_values(net);
        let mut v = vec![format!("{}   {ip}   {peers}", net.name())];
        if let Some(sample) = self.monitor.sample(&net.file) {
            v.push(format!(
                "v{}   {} s {}",
                sample.version,
                sample.at.elapsed().as_secs(),
                tr("ago")
            ));
        }
        if let Some(old) = self.app.old.nets.iter().find(|n| n.file == net.file) {
            v.push(format!(
                "{}  {}/{}",
                tr("on_disk"),
                if old.enabled {
                    "config"
                } else {
                    "config-disabled"
                },
                old.file
            ));
        }
        if let Some(c) = self.changes().iter().find(|c| c.net == Some(self.row)) {
            v.push(c.title.clone());
        }
        v.extend(net.details());
        v
    }
    fn table(&self, f: &mut Frame, area: Rect, changes: &[Change]) {
        let nets = &self.draft.plan.nets;
        let enabled = self.app.old.nets.iter().filter(|n| n.enabled).count();
        let title = format!(
            " {}   {} {}   {} {}   {}/{} ",
            tr("networks"),
            enabled,
            tr("enabled"),
            self.app.old.nets.len() - enabled,
            tr("disabled"),
            (self.row + 1).min(nets.len()),
            nets.len()
        );
        let inner = panel(f, area, &title);
        let [header, list, server] = Layout::vertical([Length(1), Min(1), Length(1)]).areas(inner);
        let width = inner.width.saturating_sub(2) as usize;
        let columns = |items: [String; 4]| {
            let mut row = String::new();
            for (s, w) in items.iter().zip([
                width * 22 / 100,
                width * 30 / 100,
                width * 24 / 100,
                width * 24 / 100,
            ]) {
                let cell = fit(s, w.saturating_sub(1));
                row.push_str(&cell);
                row.push_str(&" ".repeat(w.saturating_sub(cell.width())));
            }
            row
        };
        text(
            f,
            header,
            &format!(
                "  {}",
                columns([
                    tr("name_short"),
                    tr("virtual_ip"),
                    tr("peer_state"),
                    tr("pending_short")
                ])
            ),
        );
        let mut counts = std::collections::HashMap::new();
        for n in nets {
            *counts.entry(n.name()).or_insert(0) += 1;
        }
        let height = usize::from(list.height);
        let start = self
            .row
            .saturating_sub(height / 2)
            .min(nets.len().saturating_sub(height));
        let rows = nets
            .iter()
            .enumerate()
            .skip(start)
            .take(height)
            .map(|(i, n)| {
                let mut name = n.name();
                if counts[&name] > 1 {
                    name = format!("{}·{}", fit(n.instance_id().unwrap_or(&n.file), 5), name);
                }
                let (ip, state) = self.live_values(n);
                let pending = changes.iter().find(|c| c.net == Some(i)).map_or_else(
                    || "-".into(),
                    |c| c.title.trim_end_matches(&n.name()).trim().to_owned(),
                );
                let cells = columns([name, ip, state, pending]);
                if self.table {
                    cells
                } else {
                    format!("  {cells}")
                }
            })
            .collect::<Vec<_>>();
        lines(
            f,
            list,
            &rows,
            self.table.then_some(self.row.saturating_sub(start)),
            0,
        );
        text(
            f,
            server,
            &format!(
                "{}   {}",
                tr("draft_server"),
                service::masked(self.draft.plan.server.as_deref())
            ),
        );
    }
    fn overview(&self, f: &mut Frame, area: Rect, changes: &[Change]) {
        let bar = labels(&self.bar());
        let selected = (!self.table).then_some(self.home);
        let right = if self.compact() {
            let [actions, right] = Layout::vertical([Length(1), Min(1)]).areas(area);
            buttons(f, actions, &bar, selected);
            right
        } else {
            let [actions, right] = Layout::horizontal([Length(25), Min(1)]).areas(area);
            let list = panel(f, actions, &tr("actions_short"));
            lines(f, list, &bar, selected, 0);
            right
        };
        let mut checks = self.preflight();
        if let Some(run) = self.history.iter().find(|r| r.dir == self.app.dir) {
            checks.insert(1, format!("{}   {}", tr("last_run"), follow::label(run)));
        }
        if !self.installed() || self.app.files_only {
            let inner = panel(f, right, &tr("preflight"));
            if !changes.is_empty() {
                checks.insert(0, changes[0].title.clone());
            }
            lines(f, inner, &wrap(&checks, inner.width), None, self.scroll);
            return;
        }
        let [table, pending] = Layout::vertical([
            Min(6),
            Length(if self.size == Size::Wide {
                10
            } else if self.size == Size::Small {
                4
            } else {
                7
            }),
        ])
        .areas(right);
        self.table(f, table, changes);
        let inner = panel(
            f,
            pending,
            &format!(
                " {} {}   {} ",
                changes.len(),
                tr("pending_short"),
                tr("in_memory")
            ),
        );
        let mut list = vec![];
        if !changes.is_empty() {
            list.push(
                changes
                    .iter()
                    .map(|c| c.title.clone())
                    .collect::<Vec<_>>()
                    .join("    "),
            );
            list.push(self.risk());
        }
        list.extend(checks);
        lines(f, inner, &list, None, self.scroll);
    }
    fn network_page(&self, f: &mut Frame, area: Rect, changes: &[Change]) {
        let [tools, main] = Layout::vertical([Length(1), Min(1)]).areas(area);
        buttons(
            f,
            tools,
            &labels(&self.tools()),
            (!self.table).then_some(self.tool),
        );
        let [table, details] = if self.compact() {
            Layout::vertical([Min(6), Length(if self.size == Size::Small { 4 } else { 8 })])
                .areas(main)
        } else {
            Layout::horizontal([Percentage(59), Percentage(41)]).areas(main)
        };
        self.table(f, table, changes);
        let body = panel(f, details, &tr("details"));
        lines(
            f,
            body,
            &wrap(&self.details(), body.width),
            None,
            self.scroll,
        );
    }
    fn form_page(&self, f: &mut Frame, area: Rect) {
        let editor = self.editor.as_ref().unwrap();
        let name = self.editing.map_or_else(
            || tr("new"),
            |i| {
                format!(
                    "{}  {}  {}",
                    tr("edit_row"),
                    self.draft.plan.nets[i].name(),
                    self.draft.plan.nets[i].file
                )
            },
        );
        let body = panel(f, area, &name);
        let [list, hint] = Layout::vertical([Min(1), Length(3)]).areas(body);
        let rows = editor.rows();
        lines(f, list, &rows, Some(editor.selected()), 0);
        lines(f, hint, &wrap(&[editor.hint()], hint.width), None, 0);
    }
    fn versions(&self, f: &mut Frame, area: Rect) {
        let channels = labels(&[
            "stable",
            "nightly_short",
            "pre_short",
            "tag",
            "local_zip",
            "custom_url",
            "proxy_short",
            "adopt",
        ]);
        let [left, right] = if self.size == Size::Small {
            Layout::vertical([Length(9), Min(1)]).areas(area)
        } else {
            Layout::horizontal([Percentage(42), Percentage(58)]).areas(area)
        };
        let inner = panel(f, left, &tr("channel"));
        lines(f, inner, &channels, Some(self.channel), 0);
        let detail = panel(f, right, &self.platform);
        let content = vec![
            tr(if self.lookup.is_some() {
                "loading"
            } else {
                "metadata_only"
            }),
            tr(if self.proxy.is_empty() {
                "direct"
            } else {
                "trust"
            }),
            tr("pin"),
            tr("local_trust"),
        ];
        lines(f, detail, &wrap(&content, detail.width), None, self.scroll);
    }
    fn review_page(&self, f: &mut Frame, area: Rect, changes: &[Change]) {
        let [rows, details, risk, actions] = Layout::vertical([
            Min(3),
            Length(if self.size == Size::Small { 4 } else { 7 }),
            Length(3),
            Length(1),
        ])
        .areas(area);
        let list = panel(f, rows, &self.app.dir.display().to_string());
        lines(
            f,
            list,
            &changes.iter().map(|v| v.title.clone()).collect::<Vec<_>>(),
            Some(self.change),
            0,
        );
        let inner = panel(f, details, &tr("diff"));
        if let Some(c) = changes.get(self.change) {
            lines(f, inner, &wrap(&c.lines, inner.width), None, self.scroll);
        }
        lines(f, risk, &wrap(&[self.risk()], risk.width), None, 0);
        buttons(
            f,
            actions,
            &labels(&["continue_edit", "undo", "apply"]),
            Some(self.button),
        );
    }
    fn uninstall(&self, f: &mut Frame, area: Rect) {
        let [list, options, warn] = Layout::vertical([Min(2), Length(3), Length(3)]).areas(area);
        let inner = panel(
            f,
            list,
            &format!("{}   {}", self.app.service.name, self.app.dir.display()),
        );
        let mut items = vec![tr("confirm_managed")];
        if !self.purge
            && !self.app.files_only
            && let Some(home) = jobs::home()
        {
            items.push(format!(
                "{}  {}/easytier-config-backup-*",
                tr("backup"),
                home.display()
            ));
        }
        items.extend(
            self.app
                .removals()
                .iter()
                .filter(|p| self.purge || !p.to_string_lossy().starts_with("backup"))
                .map(|p| p.display().to_string()),
        );
        lines(f, inner, &wrap(&items, inner.width), None, self.scroll);
        lines(
            f,
            options,
            &labels(&["archive", "purge"]),
            Some(usize::from(self.purge)),
            0,
        );
        lines(f, warn, &wrap(&[tr("ssh_remove")], warn.width), None, 0);
    }
    pub(super) fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let size = Size::from(area);
        if self.size != size {
            let key = self.bar().get(self.home).copied();
            self.size = size;
            self.home = self.bar().iter().position(|k| Some(*k) == key).unwrap_or(0);
            self.button = 0;
            for p in &mut self.popups {
                p.index = 0;
                p.offset = 0;
            }
        }
        let changes = self.changes();
        if size == Size::Tiny {
            notice(
                f,
                &format!(
                    "{}  {} {}",
                    tr("resize"),
                    changes.len(),
                    tr("pending_short")
                ),
            );
            return;
        }
        let title = tr(match self.page {
            Page::Home => "overview",
            Page::Networks => "manage",
            Page::Form => {
                if self.editing.is_some() {
                    "edit_row"
                } else {
                    "new"
                }
            }
            Page::Versions => "channel",
            Page::Review => "review",
            Page::Remove => "uninstall",
        });
        let [header, main, footer] = Layout::vertical([Length(4), Min(1), Length(3)]).areas(area);
        let body = panel(f, header, &format!(" EasyTier / {title} "));
        let info = format!(
            "{}   {}   {}    {} {}",
            self.platform,
            service::init(),
            &*rust_i18n::locale(),
            changes.len(),
            tr("pending_short")
        );
        lines(f, body, &[info, self.status()], None, 0);
        match self.page {
            Page::Home => self.overview(f, main, &changes),
            Page::Networks => self.network_page(f, main, &changes),
            Page::Form => self.form_page(f, main),
            Page::Versions => self.versions(f, main),
            Page::Review => self.review_page(f, main, &changes),
            Page::Remove => self.uninstall(f, main),
        }
        let key = if !self.popups.is_empty() || self.input.is_some() {
            "popup_keys"
        } else {
            match self.page {
                Page::Review => "review_keys",
                Page::Form => "form_keys",
                Page::Remove => "remove_keys",
                Page::Networks => "net_keys",
                _ => "home_keys",
            }
        };
        let inner = panel(f, footer, "");
        text(f, inner, &tr(key));
        if let Some((kind, field)) = &self.input {
            let rect = center(main, 88, 8);
            f.render_widget(Clear, Rect::new(area.x, rect.y, area.width, rect.height));
            let inside = panel(f, rect, &field.title);
            let hint = match kind {
                Edit::Proxy => tr("trust"),
                Edit::Network => self.editor.as_ref().unwrap().hint(),
                Edit::File | Edit::Url => tr("local_trust"),
                _ => tr("popup_keys"),
            };
            let mut list = vec![
                format!(
                    "> [{}]",
                    field.display(inside.width.saturating_sub(5) as usize)
                ),
                String::new(),
            ];
            list.extend(wrap(&[hint], inside.width));
            lines(f, inside, &list, None, 0);
        }
        if let Some(p) = self.popups.last_mut() {
            p.last_page = popup(f, &p.title, &p.items, p.index, p.offset);
        }
        if !self.message.is_empty() {
            let rect = center(footer, area.width, 3);
            f.render_widget(Clear, Rect::new(area.x, rect.y, area.width, rect.height));
            lines(
                f,
                rect,
                &wrap(std::slice::from_ref(&self.message), rect.width),
                None,
                0,
            );
        }
    }
}
