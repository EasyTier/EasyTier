//! This screen also works without a readable installation directory.
use super::*;
use ratatui::{
    Frame,
    layout::{Constraint::*, Layout},
};
use std::time::{Duration, Instant};
use view::{lines, panel, wrap};

fn time(t: u64) -> String {
    format!("{:02}:{:02}:{:02}", t / 3600 % 24, t / 60 % 60, t % 60)
}
pub(super) fn label(run: &Run) -> String {
    format!(
        "{}  {}  {}  {}  {}  {}  {}",
        run.id.chars().take(8).collect::<String>(),
        chrono::DateTime::from_timestamp(run.started as i64, 0)
            .unwrap_or_default()
            .format("%Y-%m-%d %H:%M UTC"),
        tr(&run.state),
        run.service,
        run.version,
        tr(match run.action.as_str() {
            "install" => "install_service",
            "remove" => "uninstall",
            "update" => "upgrade",
            "files" => "files_short",
            key => key,
        }),
        run.dir.display()
    )
}

fn describe(event: &jobs::Event, now: u64) -> String {
    let mut s = tr(&event.key);
    if event.key == "fetch_zip" && event.done > 0 {
        let mb = event.done as f64 / 1048576.;
        let target = if event.total == 0 {
            "?".into()
        } else {
            format!("{:.1}", event.total as f64 / 1048576.)
        };
        s.push_str(&format!(
            "  {mb:.1}/{target} MiB  {:.1} MiB/s  {} {}",
            mb / now.saturating_sub(event.at).max(1) as f64,
            tr("retry"),
            event.retry
        ));
    } else if event.total > 0 {
        s.push_str(&format!("  {}/{}", event.done, event.total));
        if event.key == "job_observe" {
            let filled = (event.done.min(12)) as usize;
            s.push_str(&format!(
                "  [{}{}]",
                "#".repeat(filled),
                "-".repeat(12 - filled)
            ));
        }
    }
    format!("{}   {}", s, event.detail)
}

fn draw(f: &mut Frame, run: &Run, offset: Option<usize>, logs: bool) {
    let area = f.area();
    let size = Size::from(area);
    if size == Size::Tiny {
        view::notice(f, &format!("{}   {}", tr("resize"), label(run)));
        return;
    }
    let [head, body, footer] = Layout::vertical([Length(4), Min(1), Length(3)]).areas(area);
    let status = panel(f, head, &format!(" EasyTier / {} ", tr("history")));
    let mut top = vec![label(run)];
    top.push(if run.active() {
        tr("run_help")
    } else {
        format!(
            "{}  {}   {}",
            run.service,
            tr(if run.running { "running" } else { "stopped" }),
            run.dir.display()
        )
    });
    lines(f, status, &top, None, 0);
    let (progress, journal) = match size {
        Size::Wide => {
            let [a, b] = Layout::horizontal([Percentage(46), Percentage(54)]).areas(body);
            (Some(a), Some(b))
        }
        Size::Compact => {
            let [a, b] = Layout::vertical([Percentage(58), Percentage(42)]).areas(body);
            (Some(a), Some(b))
        }
        _ if logs => (None, Some(body)),
        _ => (Some(body), None),
    };
    let mut steps = Vec::new();
    let mut events = Vec::new();
    for (i, e) in run.events.iter().enumerate() {
        let last = i + 1 == run.events.len();
        let mark = if e.failed
            || matches!(
                e.key.as_str(),
                "job_rollback" | "job_failed" | "job_recovery" | "job_warning"
            ) {
            "!!"
        } else if last && run.active() {
            ".."
        } else {
            "ok"
        };
        let when = run.events.get(i + 1).map(|e| e.at).unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
        let desc = describe(e, when);
        let intermediate = e.key == "job_observe"
            && run
                .events
                .get(i + 1)
                .is_some_and(|v| v.key == "job_observe")
            && !e.failed;
        if !intermediate {
            steps.push(format!("[{mark}] {desc}"));
        }
        events.push(format!("{}  [{mark}] {desc}", time(e.at)));
    }
    if run.action == "files" && run.state == "job_success" {
        steps.push(format!("{} --help", run.dir.join(platform::CORE).display()));
        steps.push(format!(
            "easytier-installer uninstall --install-dir \"{}\"",
            run.dir.display()
        ));
    }
    if let Some(rect) = progress {
        let list = panel(f, rect, &tr(&run.state));
        lines(f, list, &steps, None, steps.len());
    }
    if let Some(rect) = journal {
        let list = panel(
            f,
            rect,
            &format!(
                "{} UTC   {}",
                tr("log"),
                if offset.is_some() {
                    tr("paused")
                } else {
                    tr("following")
                }
            ),
        );
        lines(
            f,
            list,
            &wrap(&events, list.width),
            None,
            offset.unwrap_or(usize::MAX),
        );
    }
    let help = panel(f, footer, "");
    view::text(
        f,
        help,
        &tr(if run.active() {
            "watch_keys"
        } else {
            "result_keys"
        }),
    );
}

pub(super) fn watch(screen: &mut Screen, id: &str, last: &mut Option<Run>) -> Result<bool> {
    *last = Some(jobs::read(id)?);
    screen.clear()?;
    let mut updated = Instant::now();
    let mut offset = None;
    let mut logs = false;
    let mut leave = None;
    let mut help = false;
    loop {
        let run = last.as_mut().unwrap();
        if run.active() && updated.elapsed() >= Duration::from_millis(130) {
            *run = jobs::read(id)?;
            updated = Instant::now();
            if !run.active() {
                leave = None;
            }
        }
        let (rect, event) = screen.next(|f| {
            draw(f, run, offset, logs);
            if Size::from(f.area()) == Size::Tiny {
                return;
            }
            if let Some(i) = leave {
                view::popup(
                    f,
                    &tr("run_help"),
                    &labels(&["keep_watching", "detach"]),
                    i,
                    0,
                );
            }
            if help {
                view::popup(f, &tr("keys"), &labels(&["watch_keys", "run_help"]), 0, 0);
            }
        })?;
        let k = match event {
            Input::Interrupt => Char('q'),
            Input::Key(k) => k,
            Input::Resize => {
                leave = None;
                continue;
            }
            _ => continue,
        };
        if Size::from(rect) == Size::Tiny {
            continue;
        }
        if help {
            help = false;
            continue;
        }
        if let Some(i) = leave {
            match k {
                Enter if i == 1 => return Ok(true),
                Enter | Esc => leave = None,
                Tab | Left | Right | Up | Down => leave = Some(1 - i),
                _ => {}
            }
        } else {
            match k {
                Esc | Char('q') if run.active() => leave = Some(0),
                Char('q') => return Ok(true),
                Enter | Esc if !run.active() => return Ok(false),
                Tab | BackTab => logs = !logs,
                PageUp | Up => {
                    logs = true;
                    offset = Some(offset.unwrap_or(run.events.len()).saturating_sub(5));
                }
                PageDown | Down => {
                    logs = true;
                    offset = offset.map(|i| i + 5);
                }
                End => offset = None,
                Char('?') => help = true,
                _ => {}
            }
        }
    }
}
