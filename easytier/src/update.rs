use std::{
    cmp::Ordering,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, bail};

use crate::common::constants::EASYTIER_VERSION;

pub const RELEASE_API_URL: &str = "https://api.github.com/repos/EasyTier/EasyTier/releases/latest";
pub const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/EasyTier/EasyTier/releases/download";
pub const DEFAULT_CRON_SCHEDULE: &str = "0 4 * * *";
pub const CRON_MARKER: &str = "# easytier-cli auto update";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestRelease {
    pub tag: String,
    pub version: String,
    pub asset_name: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub check: bool,
    pub force: bool,
    pub target: Option<String>,
}

pub fn normalize_version(raw: &str) -> &str {
    let raw = raw.trim();
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    raw.split(['-', '~']).next().unwrap_or(raw)
}

fn version_parts(raw: &str) -> Vec<u64> {
    normalize_version(raw)
        .split('.')
        .map(|part| {
            let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().unwrap_or(0)
        })
        .collect()
}

pub fn compare_versions(current: &str, latest: &str) -> Ordering {
    let current = version_parts(current);
    let latest = version_parts(latest);
    let len = current.len().max(latest.len());
    for index in 0..len {
        let left = current.get(index).copied().unwrap_or(0);
        let right = latest.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

pub fn release_target_for(os: &str, arch: &str) -> Option<&'static str> {
    Some(match (os, arch) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("linux", "riscv64") => "linux-riscv64",
        ("linux", "loongarch64") => "linux-loongarch64",
        ("linux", "powerpc64") => "linux-ppc64le",
        ("linux", "arm") => "linux-armhf",
        ("linux", "mips") => "linux-mips",
        ("macos", "x86_64") => "macos-x86_64",
        ("macos", "aarch64") => "macos-aarch64",
        ("windows", "x86_64") => "windows-x86_64",
        ("windows", "x86") => "windows-i686",
        ("windows", "aarch64") => "windows-arm64",
        ("freebsd", "x86_64") => "freebsd-13.2-x86_64",
        _ => return None,
    })
}

pub fn detect_release_target() -> Option<&'static str> {
    release_target_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn release_asset_name(tag: &str, target: &str) -> String {
    format!("easytier-{target}-{tag}.zip")
}

pub fn release_download_url(tag: &str, target: &str) -> String {
    format!(
        "{RELEASE_DOWNLOAD_BASE}/{tag}/{}",
        release_asset_name(tag, target)
    )
}

pub fn parse_latest_release(json: &str, target: &str) -> anyhow::Result<LatestRelease> {
    let value: serde_json::Value =
        serde_json::from_str(json).context("failed to parse the GitHub release response")?;
    let tag = value
        .get("tag_name")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .context("the GitHub release response does not contain a tag_name")?
        .to_string();
    let version = normalize_version(&tag).to_string();
    let asset_name = release_asset_name(&tag, target);
    let download_url = value
        .get("assets")
        .and_then(|value| value.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|asset| {
                let name = asset.get("name")?.as_str()?;
                if name != asset_name {
                    return None;
                }
                asset
                    .get("browser_download_url")
                    .and_then(|url| url.as_str())
                    .map(str::to_string)
            })
        })
        .unwrap_or_else(|| release_download_url(&tag, target));

    Ok(LatestRelease {
        tag,
        version,
        asset_name,
        download_url,
    })
}

fn run_curl(args: &[&str]) -> anyhow::Result<std::process::Output> {
    Command::new("curl")
        .args(["-fsSL", "--max-time", "60"])
        .args(args)
        .output()
        .context("failed to run curl; install curl to use the updater")
}

pub fn fetch_latest_release(target: &str) -> anyhow::Result<LatestRelease> {
    let output = run_curl(&[RELEASE_API_URL])?;
    if !output.status.success() {
        bail!(
            "failed to query the latest release: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let body = String::from_utf8(output.stdout)
        .context("the GitHub release response is not valid UTF-8")?;
    parse_latest_release(&body, target)
}

fn download_archive(url: &str, destination: &Path) -> anyhow::Result<()> {
    let destination = destination.to_string_lossy().into_owned();
    let output = run_curl(&["--retry", "3", "-o", destination.as_str(), url])?;
    if !output.status.success() {
        bail!(
            "failed to download {url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(windows)]
fn extract_archive(archive: &Path, destination: &Path) -> anyhow::Result<()> {
    let script = format!(
        "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
        archive.display(),
        destination.display()
    );
    let status = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .context("failed to run PowerShell to extract the update archive")?;
    if !status.success() {
        bail!("failed to extract the update archive");
    }
    Ok(())
}

#[cfg(not(windows))]
fn extract_archive(archive: &Path, destination: &Path) -> anyhow::Result<()> {
    let status = Command::new("unzip")
        .arg("-oq")
        .arg(archive)
        .arg("-d")
        .arg(destination)
        .status()
        .context("failed to run unzip; install unzip to use the updater")?;
    if !status.success() {
        bail!("failed to extract the update archive");
    }
    Ok(())
}

fn find_payload_root(extracted: &Path, target: &str) -> PathBuf {
    let expected = extracted.join(format!("easytier-{target}"));
    if expected.is_dir() {
        expected
    } else {
        extracted.to_path_buf()
    }
}

fn replace_binary(source: &Path, destination: &Path) -> anyhow::Result<()> {
    let file_name = destination
        .file_name()
        .context("the destination binary has no file name")?
        .to_string_lossy();
    let staged = destination.with_file_name(format!(".{file_name}.new"));
    fs::copy(source, &staged).with_context(|| {
        format!(
            "failed to stage {} next to {}",
            source.display(),
            destination.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&staged)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&staged, permissions)?;
    }

    #[cfg(windows)]
    {
        if destination.exists() {
            let backup = destination.with_file_name(format!("{file_name}.old"));
            let _ = fs::remove_file(&backup);
            fs::rename(destination, &backup).with_context(|| {
                format!(
                    "failed to move the running binary {} aside",
                    destination.display()
                )
            })?;
        }
    }

    fs::rename(&staged, destination).with_context(|| {
        format!(
            "failed to install the new binary at {}",
            destination.display()
        )
    })?;
    Ok(())
}

pub fn apply_update(release: &LatestRelease, target: &str) -> anyhow::Result<()> {
    let executable = std::env::current_exe().context("failed to locate the current executable")?;
    let install_dir = executable
        .parent()
        .context("failed to locate the EasyTier installation directory")?;
    let temp_dir = std::env::temp_dir().join(format!("easytier-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir)
        .with_context(|| format!("failed to create {}", temp_dir.display()))?;

    let result = (|| {
        let archive = temp_dir.join("release.zip");
        download_archive(&release.download_url, &archive)?;
        let extracted = temp_dir.join("extracted");
        fs::create_dir_all(&extracted)?;
        extract_archive(&archive, &extracted)?;
        let payload = find_payload_root(&extracted, target);
        let suffix = std::env::consts::EXE_SUFFIX;

        let mut installed = 0usize;
        for name in ["easytier-core", "easytier-cli"] {
            let file_name = format!("{name}{suffix}");
            let source = payload.join(&file_name);
            if !source.is_file() {
                continue;
            }
            replace_binary(&source, &install_dir.join(&file_name))?;
            installed += 1;
        }
        if installed == 0 {
            bail!(
                "the downloaded archive does not contain easytier-core or easytier-cli for {target}"
            );
        }
        Ok(installed)
    })();

    let _ = fs::remove_dir_all(&temp_dir);
    result.map(|_| ())
}

fn quote_shell_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    if path
        .chars()
        .any(|character| character.is_whitespace() || matches!(character, '\'' | '"'))
    {
        format!("'{}'", path.replace('\'', "'\\''"))
    } else {
        path.into_owned()
    }
}

pub fn cron_entry(schedule: &str, cli_path: &Path) -> String {
    format!(
        "{} {} update --yes {CRON_MARKER}",
        schedule.trim(),
        quote_shell_path(cli_path)
    )
}

pub fn has_cron_entry(contents: &str) -> bool {
    contents.lines().any(|line| line.contains(CRON_MARKER))
}

pub fn upsert_cron_entry(contents: &str, entry: &str) -> String {
    let mut lines: Vec<&str> = contents
        .lines()
        .filter(|line| !line.contains(CRON_MARKER))
        .collect();
    lines.push(entry);
    format!("{}\n", lines.join("\n"))
}

pub fn remove_cron_entry(contents: &str) -> String {
    let lines: Vec<&str> = contents
        .lines()
        .filter(|line| !line.contains(CRON_MARKER))
        .collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn read_crontab() -> anyhow::Result<String> {
    let output = Command::new("crontab")
        .arg("-l")
        .output()
        .context("failed to run crontab; automatic updates require cron")?;
    if output.status.success() {
        return Ok(
            String::from_utf8(output.stdout).context("the current crontab is not valid UTF-8")?
        );
    }
    Ok(String::new())
}

fn write_crontab(contents: &str) -> anyhow::Result<()> {
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(Stdio::piped())
        .spawn()
        .context("failed to run crontab; automatic updates require cron")?;
    child
        .stdin
        .as_mut()
        .context("failed to write the crontab")?
        .write_all(contents.as_bytes())?;
    let status = child.wait()?;
    if !status.success() {
        bail!("crontab rejected the automatic update entry");
    }
    Ok(())
}

pub fn install_crontab(schedule: &str, cli_path: &Path) -> anyhow::Result<String> {
    if cfg!(windows) {
        bail!("automatic update through crontab is not supported on Windows");
    }
    let existing = read_crontab()?;
    let entry = cron_entry(schedule, cli_path);
    write_crontab(&upsert_cron_entry(&existing, &entry))?;
    Ok(entry)
}

pub fn remove_crontab() -> anyhow::Result<bool> {
    if cfg!(windows) {
        bail!("automatic update through crontab is not supported on Windows");
    }
    let existing = read_crontab()?;
    if !has_cron_entry(&existing) {
        return Ok(false);
    }
    write_crontab(&remove_cron_entry(&existing))?;
    Ok(true)
}

pub fn crontab_entry() -> anyhow::Result<Option<String>> {
    if cfg!(windows) {
        bail!("automatic update through crontab is not supported on Windows");
    }
    Ok(read_crontab()?
        .lines()
        .find(|line| line.contains(CRON_MARKER))
        .map(str::to_string))
}

pub fn run_update(options: &UpdateOptions) -> anyhow::Result<()> {
    let target = options
        .target
        .clone()
        .or_else(|| detect_release_target().map(str::to_string))
        .context("this platform does not have a published EasyTier release")?;
    let release = fetch_latest_release(&target)?;

    println!("Current version: {EASYTIER_VERSION}");
    println!("Latest version:  {}", release.tag);

    if !options.force && compare_versions(EASYTIER_VERSION, &release.tag) != Ordering::Less {
        println!("EasyTier is already up to date.");
        return Ok(());
    }

    if options.check {
        println!("A newer EasyTier release is available: {}", release.tag);
        return Ok(());
    }

    apply_update(&release, &target)?;
    println!(
        "EasyTier was updated to {}. Restart easytier-core to use the new version.",
        release.tag
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_ignores_git_suffixes() {
        assert_eq!(
            compare_versions("2.7.1-abcdef~20260101", "v2.7.1"),
            Ordering::Equal
        );
        assert_eq!(compare_versions("2.7.1", "v2.7.2"), Ordering::Less);
        assert_eq!(compare_versions("2.7.10", "v2.7.2"), Ordering::Greater);
        assert_eq!(compare_versions("v2.8", "2.8.0"), Ordering::Equal);
    }

    #[test]
    fn release_targets_match_published_artifacts() {
        assert_eq!(release_target_for("linux", "x86_64"), Some("linux-x86_64"));
        assert_eq!(
            release_target_for("linux", "aarch64"),
            Some("linux-aarch64")
        );
        assert_eq!(
            release_target_for("macos", "aarch64"),
            Some("macos-aarch64")
        );
        assert_eq!(
            release_target_for("windows", "x86_64"),
            Some("windows-x86_64")
        );
        assert_eq!(
            release_target_for("freebsd", "x86_64"),
            Some("freebsd-13.2-x86_64")
        );
        assert_eq!(release_target_for("linux", "sparc64"), None);
    }

    #[test]
    fn parses_latest_release_and_prefers_the_matching_asset() {
        let json = r#"{
            "tag_name": "v2.7.2",
            "assets": [
                {"name": "easytier-linux-x86_64-v2.7.2.zip", "browser_download_url": "https://example.test/x86_64.zip"},
                {"name": "easytier-linux-aarch64-v2.7.2.zip", "browser_download_url": "https://example.test/aarch64.zip"}
            ]
        }"#;
        let release = parse_latest_release(json, "linux-aarch64").unwrap();
        assert_eq!(release.tag, "v2.7.2");
        assert_eq!(release.version, "2.7.2");
        assert_eq!(release.asset_name, "easytier-linux-aarch64-v2.7.2.zip");
        assert_eq!(release.download_url, "https://example.test/aarch64.zip");
    }

    #[test]
    fn falls_back_to_the_standard_download_url() {
        let json = r#"{"tag_name": "v2.7.2", "assets": []}"#;
        let release = parse_latest_release(json, "linux-x86_64").unwrap();
        assert_eq!(
            release.download_url,
            "https://github.com/EasyTier/EasyTier/releases/download/v2.7.2/easytier-linux-x86_64-v2.7.2.zip"
        );
    }

    #[test]
    fn cron_entries_are_replaced_instead_of_duplicated() {
        let cli = Path::new("/opt/easy tier/easytier-cli");
        let first = cron_entry(DEFAULT_CRON_SCHEDULE, cli);
        assert_eq!(
            first,
            "0 4 * * * '/opt/easy tier/easytier-cli' update --yes # easytier-cli auto update"
        );

        let existing = format!("MAILTO=root\n{first}\n");
        let second = cron_entry("30 1 * * *", cli);
        let updated = upsert_cron_entry(&existing, &second);
        assert_eq!(updated, format!("MAILTO=root\n{second}\n"));
        assert!(has_cron_entry(&updated));
        assert_eq!(remove_cron_entry(&updated), "MAILTO=root\n");
        assert_eq!(remove_cron_entry(""), "");
    }
}
