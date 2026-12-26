use anyhow::{Result, ensure};
use crossterm::{
    cursor::{Hide, Show},
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{DefaultTerminal, Frame, backend::CrosstermBackend, layout::Rect};
use rust_i18n::t;
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

static SCREEN: AtomicBool = AtomicBool::new(false);
fn restore() {
    if SCREEN.swap(false, Ordering::SeqCst) {
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
    crate::ui::FULLSCREEN.store(false, Ordering::Relaxed);
}

pub struct Screen(DefaultTerminal);
impl Drop for Screen {
    fn drop(&mut self) {
        restore();
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum Size {
    Wide,
    Compact,
    Small,
    Tiny,
}
impl Size {
    pub fn from(area: Rect) -> Self {
        match (area.width, area.height) {
            (100.., 28..) => Self::Wide,
            (80.., 24..) => Self::Compact,
            (60.., 18..) => Self::Small,
            _ => Self::Tiny,
        }
    }
}

pub enum Input {
    Key(KeyCode),
    Paste(String),
    Interrupt,
    Resize,
    Tick,
}

impl Screen {
    pub fn open() -> Result<Self> {
        ensure!(
            std::env::var("TERM").as_deref() != Ok("dumb"),
            t!("no_terminal")
        );
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore();
            hook(info)
        }));
        terminal::enable_raw_mode()?;
        SCREEN.store(true, Ordering::SeqCst);
        crate::ui::FULLSCREEN.store(true, Ordering::Relaxed);
        let result = (|| {
            execute!(
                io::stdout(),
                EnterAlternateScreen,
                Hide,
                EnableBracketedPaste
            )?;
            Ok(Self(DefaultTerminal::new(CrosstermBackend::new(
                io::stdout(),
            ))?))
        })();
        if result.is_err() {
            restore();
        }
        result
    }
    // Some terminal emulators retain the trailing cell of a double-width
    // character across overlays. Start a new surface when the page changes.
    pub fn clear(&mut self) -> Result<()> {
        self.0.resize(self.0.size()?.into())?;
        Ok(())
    }

    // Poll and read on the same thread. No reader can consume input after Drop.
    pub fn next(&mut self, draw: impl FnOnce(&mut Frame)) -> Result<(Rect, Input)> {
        let area = self.0.draw(draw)?.area;
        let input = if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    if k.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(k.code, KeyCode::Char('c' | 'C'))
                    {
                        Input::Interrupt
                    } else {
                        Input::Key(k.code)
                    }
                }
                Event::Resize(..) => Input::Resize,
                Event::Paste(s) => Input::Paste(s),
                _ => Input::Tick,
            }
        } else {
            Input::Tick
        };
        Ok((area, input))
    }
}

pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect()
}
pub fn fit(text: &str, width: usize) -> String {
    let text = clean(text);
    if text.width() <= width {
        return text;
    }
    let mut out = String::new();
    let mut used = 1;
    for g in text.graphemes(true) {
        used += g.width();
        if used > width {
            break;
        }
        out.push_str(g);
    }
    if width > 0 {
        out.push('…');
    }
    out
}

pub struct Field {
    pub title: String,
    pub text: String,
    pub hidden: bool,
    pos: usize,
}
impl Field {
    pub fn new(title: String, text: String, hidden: bool) -> Self {
        Self {
            title,
            pos: text.len(),
            text,
            hidden,
        }
    }
    pub fn insert(&mut self, s: &str) {
        let value = s.replace(['\r', '\n', '\t'], " ");
        if value.chars().any(char::is_control) || self.text.len() + value.len() > 65536 {
            return;
        }
        self.text.insert_str(self.pos, &value);
        self.pos += value.len();
        self.pos = self
            .text
            .grapheme_indices(true)
            .map(|(i, _)| i)
            .find(|&i| i >= self.pos)
            .unwrap_or(self.text.len());
    }
    pub fn key(&mut self, key: KeyCode) {
        use KeyCode::*;
        let prev = self.text[..self.pos]
            .grapheme_indices(true)
            .next_back()
            .map_or(0, |(i, _)| i);
        let next = self.pos
            + self.text[self.pos..]
                .graphemes(true)
                .next()
                .map_or(0, str::len);
        match key {
            Char(c) => self.insert(&c.to_string()),
            Home => self.pos = 0,
            End => self.pos = self.text.len(),
            Left => self.pos = prev,
            Right => self.pos = next,
            Backspace => {
                self.text.drain(prev..self.pos);
                self.pos = prev;
            }
            Delete => {
                self.text.drain(self.pos..next);
            }
            _ => {}
        }
    }
    pub fn display(&self, width: usize) -> String {
        if self.hidden {
            return t!("form_hidden").into_owned();
        }
        let mut left = &self.text[..self.pos];
        if left.width() >= width {
            let mut start = self.pos;
            let mut used = 1;
            for (i, g) in left.grapheme_indices(true).rev() {
                used += g.width();
                if used > width {
                    break;
                }
                start = i;
            }
            left = &self.text[start..self.pos];
        }
        format!(
            "{left}▏{}",
            fit(
                &self.text[self.pos..],
                width.saturating_sub(left.width() + 1)
            )
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_boundaries_and_cjk() {
        for (w, h, s) in [
            (100, 28, Size::Wide),
            (100, 24, Size::Compact),
            (80, 24, Size::Compact),
            (60, 18, Size::Small),
            (59, 30, Size::Tiny),
            (100, 17, Size::Tiny),
        ] {
            assert_eq!(Size::from(Rect::new(0, 0, w, h)), s);
        }
        assert_eq!(fit("节点ABC", 5), "节点…");
        assert!(!fit("\x1b[2J", 12).contains('\x1b'));
    }
    #[test]
    fn editing_graphemes_and_paste() {
        let mut f = Field::new(String::new(), "e\u{301}中".into(), false);
        f.key(KeyCode::Left);
        f.key(KeyCode::Backspace);
        f.insert("q\n?");
        assert_eq!(f.text, "q ?中");
        f.hidden = true;
        let masked = f.display(20);
        f.insert("sensitive");
        assert_eq!(masked, f.display(20));
    }
}
