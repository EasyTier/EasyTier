use anyhow::{Result, bail};
use colored::Colorize;
use console::style;
use dialoguer::{Confirm, Input, Select, theme::ColorfulTheme};
use rust_i18n::t;
use std::{env, fs, io::Write, path::PathBuf};

#[derive(Debug)]
pub struct Back;
impl std::fmt::Display for Back {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", t!("back"))
    }
}
impl std::error::Error for Back {}

pub fn dialoguer_theme() -> ColorfulTheme {
    ColorfulTheme {
        active_item_prefix: style("● ".to_string()).green(),
        inactive_item_prefix: style("○ ".to_string()).dim(),
        ..Default::default()
    }
}

pub fn menu(prompt: &str, items: &[&str], default: usize) -> Result<usize> {
    Ok(Select::with_theme(&dialoguer_theme())
        .with_prompt(prompt)
        .items(items)
        .default(default)
        .interact()?)
}

pub fn select(prompt: &str, items: &[&str], default: usize) -> Result<usize> {
    let back = t!("back");
    let mut all = items.to_vec();
    all.push(&back);
    let n = menu(prompt, &all, default)?;
    if n == items.len() {
        bail!(Back)
    }
    Ok(n)
}

struct Confirmation(ColorfulTheme);

impl dialoguer::theme::Theme for Confirmation {
    fn format_confirm_prompt(
        &self,
        f: &mut dyn std::fmt::Write,
        prompt: &str,
        default: Option<bool>,
    ) -> std::fmt::Result {
        let theme = &self.0;
        let value = if default.unwrap_or_default() {
            t!("yes")
        } else {
            t!("no")
        };
        write!(
            f,
            "{} {} (y/n) {} {}",
            theme.prompt_prefix,
            theme.prompt_style.apply_to(prompt),
            theme.prompt_suffix,
            theme.defaults_style.apply_to(value)
        )
    }

    fn format_confirm_prompt_selection(
        &self,
        f: &mut dyn std::fmt::Write,
        prompt: &str,
        selection: Option<bool>,
    ) -> std::fmt::Result {
        let theme = &self.0;
        let value = if selection.unwrap_or_default() {
            t!("yes")
        } else {
            t!("no")
        };
        write!(
            f,
            "{} {} {} {}",
            theme.success_prefix,
            theme.prompt_style.apply_to(prompt),
            theme.success_suffix,
            theme.values_style.apply_to(value)
        )
    }
}
pub fn confirm(prompt: &str, default: bool) -> Result<bool> {
    Ok(Confirm::with_theme(&Confirmation(dialoguer_theme()))
        .with_prompt(prompt)
        .default(default)
        .interact()?)
}

pub fn input(prompt: &str, default: &str) -> Result<String> {
    let theme = dialoguer_theme();
    let input = Input::with_theme(&theme)
        .with_prompt(prompt)
        .allow_empty(true);
    Ok(if default.is_empty() {
        input
    } else {
        input.default(default.to_owned())
    }
    .interact_text()?)
}
// An SSH terminal can disappear while we replace the service. A failed
// status write must never abort a transaction or interrupt rollback.
pub fn info(msg: &str) {
    let _ = writeln!(std::io::stdout(), "{} {msg}", "→".cyan());
}
pub fn warn(msg: &str) {
    let _ = writeln!(std::io::stderr(), "{} {msg}", "!".yellow());
}
pub fn success(msg: &str) {
    let _ = writeln!(std::io::stdout(), "{} {msg}", "✓".green());
}
pub fn error(msg: &str) {
    let _ = writeln!(std::io::stderr(), "{} {}: {msg}", "✗".red(), t!("error"));
}

fn preference() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
            .join("EasyTierInstaller/language")
    } else {
        PathBuf::from("/etc/easytier-installer/language")
    }
}

fn language(explicit: Option<&str>, saved: Option<&str>, locale: &str) -> &'static str {
    match explicit.or(saved) {
        Some("zh-CN") => "zh-CN",
        Some("en") => "en",
        _ if locale.to_ascii_lowercase().starts_with("zh") => "zh-CN",
        _ => "en",
    }
}
pub fn init(args: &[String]) {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|k| env::var(k).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let explicit = args
        .windows(2)
        .find(|w| w[0] == "--lang")
        .map(|w| w[1].as_str());
    let saved = fs::read_to_string(preference()).ok();
    rust_i18n::set_locale(language(explicit, saved.as_deref(), &locale));
}
pub fn switch() -> Result<()> {
    let lang = if select(
        &t!("language"),
        &[&t!("chinese"), &t!("english")],
        usize::from(&*rust_i18n::locale() == "en"),
    )? == 0
    {
        "zh-CN"
    } else {
        "en"
    };
    let path = preference();
    // Help and argument errors are rendered before sudo or UAC.
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(lang.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    file.persist(path)?;
    rust_i18n::set_locale(lang);
    Ok(())
}

/// Keep transport details out of normal prompts and never log a signed URL.
pub fn report(err: &anyhow::Error) {
    if err.downcast_ref::<std::io::Error>().is_some() && err.chain().count() == 1 {
        error(&t!("io_error"));
    } else {
        error(&err.to_string());
    }
    let detail = err
        .chain()
        .map(|cause| {
            if let Some(http) = cause.downcast_ref::<reqwest::Error>() {
                format!(
                    "HTTP {:?} timeout={} connect={}",
                    http.status(),
                    http.is_timeout(),
                    http.is_connect()
                )
            } else {
                cause.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    if env::args().any(|a| a == "--verbose") {
        warn(&detail);
    }
    if let Ok(mut file) = tempfile::Builder::new()
        .prefix("easytier-installer-")
        .suffix(".log")
        .tempfile()
        && crate::platform::private(file.path()).is_ok()
        && writeln!(file, "{detail}").is_ok()
        && let Ok((_, path)) = file.keep()
    {
        info(&format!("{} {}", t!("diagnostic"), path.display()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locale_precedence() {
        assert_eq!(language(None, None, "zh_CN.UTF-8"), "zh-CN");
        assert_eq!(language(None, Some("en"), "zh_CN"), "en");
        assert_eq!(language(Some("zh-CN"), Some("en"), "C"), "zh-CN");
        assert_ne!(t!("pick", locale = "zh-CN"), t!("pick", locale = "en"));
    }
}
