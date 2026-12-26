//! Resolve release metadata before confirmation. The archive itself is only
//! fetched, verified and unpacked once the user has approved the plan.

use std::{
    fs::File,
    io::{self, IsTerminal, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use reqwest::{
    StatusCode, Url,
    blocking::Client,
    header::{CONTENT_RANGE, RANGE},
};
use rust_i18n::t;
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    platform::{CLI, CORE},
    ui,
};

const RELEASES: &str = "https://github.com/EasyTier/EasyTier/releases";
const API: &str = "https://api.github.com/repos/EasyTier/EasyTier/releases";
const MIN_VERSION: Version = Version::new(2, 7, 0);

#[derive(Default, Clone)]
pub enum Source {
    #[default]
    Release,
    Nightly,
    Prerelease,
    Tag(String),
    File(PathBuf),
    Url(String),
}

#[derive(Clone, serde::Serialize, Deserialize)]
pub struct Package {
    pub asset: String,
    pub built: String,
    pub channel: String,
    pub version: String,
    pub sha256: Option<String>,
    location: Location,
}

#[derive(Clone, serde::Serialize, Deserialize)]
enum Location {
    Local(PathBuf),
    Remote(Url),
}

pub fn platform(os: &str, arch: &str) -> Result<String> {
    let unsupported = || anyhow::anyhow!(t!("pkg_unsupported", os = os, arch = arch).into_owned());
    if os == "linux" && Path::new("/etc/openwrt_release").exists() {
        return Err(unsupported());
    }
    #[cfg(windows)]
    let native = std::env::var("PROCESSOR_ARCHITEW6432")
        .or_else(|_| std::env::var("PROCESSOR_ARCHITECTURE"))
        .unwrap_or_default();
    #[cfg(windows)]
    let arch = if os == "windows" {
        use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
        let major = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .and_then(|key| key.get_value::<u32, _>("CurrentMajorVersionNumber"));
        ensure!(matches!(major, Ok(10..)), "{}", unsupported());
        match native.as_str() {
            "AMD64" => "x86_64",
            "ARM64" => "arm64",
            "x86" => "i686",
            _ => arch,
        }
    } else {
        arch
    };

    Ok(match (os, arch) {
        ("linux", "x86_64" | "aarch64" | "riscv64" | "loongarch64")
        | ("macos", "x86_64" | "aarch64")
        | ("windows", "x86_64" | "arm64" | "i686") => format!("{os}-{arch}"),
        ("freebsd", "x86_64") => "freebsd-13.2-x86_64".into(),
        ("linux", "powerpc64") if cfg!(target_endian = "little") => "linux-ppc64le".into(),
        ("linux", "arm") => {
            // A soft-float installer can itself run on hard-float hosts.
            let machine = Command::new("uname").arg("-m").output()?;
            let cpu = std::fs::read_to_string("/proc/cpuinfo")?;
            arm_package(String::from_utf8_lossy(&machine.stdout).trim(), &cpu)
                .ok_or_else(unsupported)?
                .into()
        }
        _ => return Err(unsupported()),
    })
}

fn arm_package(machine: &str, cpu: &str) -> Option<&'static str> {
    let has = |feature: &str| {
        cpu.lines()
            .filter(|line| line.starts_with("Features"))
            .any(|line| line.split_whitespace().any(|word| word == feature))
    };
    if machine.starts_with("armv6") {
        Some(if has("vfp") {
            "linux-armhf"
        } else {
            "linux-arm"
        })
    } else if machine.starts_with("armv7") || machine.starts_with("armv8") || machine == "aarch64" {
        Some(if has("vfpv3") {
            "linux-armv7hf"
        } else {
            "linux-armv7"
        })
    } else {
        None
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    updated_at: String,
}

fn filter_pre(mut releases: Vec<Release>) -> Result<Vec<Release>> {
    releases.retain(|r| !r.draft && r.prerelease && r.tag_name != "nightly");
    releases.truncate(10);
    ensure!(!releases.is_empty(), "{}", t!("pkg_none"));
    Ok(releases)
}
fn select_prerelease(mut releases: Vec<Release>, interactive: bool) -> Result<Release> {
    if !interactive {
        return Ok(releases.remove(0));
    }
    let labels: Vec<_> = releases
        .iter()
        .map(|r| {
            format!(
                "{}    {}",
                r.tag_name,
                r.published_at.split('T').next().unwrap_or_default()
            )
        })
        .collect();
    let items: Vec<_> = labels.iter().map(String::as_str).collect();
    loop {
        let index = ui::select(&t!("pkg_pre"), &items, 0)?;
        if let Err(error) = normalize_tag(&releases[index].tag_name) {
            ui::warn(&error.to_string());
            continue;
        }
        return Ok(releases.remove(index));
    }
}

fn normalize_tag(tag: &str) -> Result<String> {
    let tag = tag.trim();
    ensure!(
        !tag.is_empty()
            && !matches!(tag, "." | "..")
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.+".contains(c)),
        "{}",
        t!("pkg_tag")
    );
    if let Ok(version) = Version::parse(tag.strip_prefix('v').unwrap_or(tag)) {
        check_version(&version)?;
        return Ok(format!("v{version}"));
    }
    Ok(tag.to_owned())
}

fn check_version(version: &Version) -> Result<()> {
    ensure!(
        version >= &MIN_VERSION,
        "{}",
        t!("pkg_old", version = version)
    );
    Ok(())
}

fn parse_name(name: &str, platform: &str) -> Option<Version> {
    let version = name
        .strip_prefix(&format!("easytier-{platform}-v"))?
        .strip_suffix(".zip")?;
    version.parse().ok()
}

fn sums_entries(sums: &str) -> impl Iterator<Item = (&str, &str)> {
    sums.lines().filter_map(|line| {
        let (hash, name) = line.trim().split_once(char::is_whitespace)?;
        let name = name.trim_start().trim_start_matches('*');
        Some((name.strip_prefix("./").unwrap_or(name), hash))
    })
}

fn valid_hash(hash: &str) -> Result<String> {
    ensure!(
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "{}",
        t!("pkg_manifest")
    );
    Ok(hash.to_ascii_lowercase())
}

/// A 404 permits a separate opt-in path via the API's asset list. A malformed
/// or incomplete manifest must never downgrade to an unverified download.
fn find_asset<'a>(
    sums: Option<&'a str>,
    release: Option<&'a Release>,
    platform: &str,
) -> Result<(&'a str, Version, Option<String>)> {
    if let Some(sums) = sums {
        for (name, hash) in sums_entries(sums) {
            if let Some(version) = parse_name(name, platform) {
                return Ok((name, version, Some(valid_hash(hash)?)));
            }
        }
    } else if let Some(release) = release {
        for asset in &release.assets {
            if let Some(version) = parse_name(&asset.name, platform) {
                return Ok((&asset.name, version, None));
            }
        }
    }
    bail!("{}", t!("pkg_missing", platform = platform))
}

fn download_url(releases: &str, tag: &str, name: &str) -> String {
    if tag.is_empty() {
        format!("{releases}/latest/download/{name}")
    } else {
        format!("{releases}/download/{tag}/{name}")
    }
}

fn manifest(client: &Client, url: Url) -> Result<Option<String>> {
    let response = client.get(url).send()?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(response.error_for_status()?.text()?))
}

fn http_url(input: &str) -> Result<Url> {
    Url::parse(input)
        .ok()
        .filter(|url| matches!(url.scheme(), "https" | "http") && url.has_host())
        .context(t!("pkg_url").into_owned())
}

fn client() -> Result<Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .user_agent(concat!("easytier-installer/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .build()
        .context(t!("pkg_http").into_owned())
}

fn list(client: &Client, api: &str) -> Result<Vec<Release>> {
    filter_pre(
        client
            .get(format!("{api}?per_page=20"))
            .send()
            .and_then(|r| r.error_for_status()?.json())
            .context(t!("pkg_http").into_owned())?,
    )
}

pub fn prereleases(proxy: &str) -> Result<Vec<(String, String)>> {
    Ok(list(&client()?, &format!("{}{API}", prefix(proxy)?))?
        .into_iter()
        .map(|r| (r.tag_name, r.published_at))
        .collect())
}

fn prefix(proxy: &str) -> Result<String> {
    if proxy.is_empty() {
        return Ok(String::new());
    }
    http_url(proxy)?;
    Ok(format!("{}/", proxy.trim_end_matches('/')))
}

pub fn resolve(source: &Source, platform: &str, proxy: &str, interactive: bool) -> Result<Package> {
    let pkg = lookup(source, platform, proxy, Some(interactive))?;
    if pkg.sha256.is_none() {
        ensure!(interactive, "{}", t!("pkg_nohash"));
        if matches!(source, Source::Url(_)) {
            ensure!(ui::confirm(&t!("pkg_continue"), false)?, ui::Back);
        } else if ui::select(&t!("pkg_nohash"), &[&t!("pkg_skip"), &t!("pkg_switch")], 1)? != 0 {
            bail!(ui::Back);
        }
    }
    if !pkg.built.is_empty() {
        ui::info(&t!("pkg_built", date = &pkg.built));
    }
    Ok(pkg)
}

// None requests metadata only. No download or interactive callbacks on the UI thread.
pub fn lookup(
    source: &Source,
    platform: &str,
    proxy: &str,
    script: Option<bool>,
) -> Result<Package> {
    if let Source::File(path) = source {
        ensure!(path.is_file(), "{}", t!("pkg_file", path = path.display()));
        let path = path.canonicalize()?;
        let mut hash = Sha256::new();
        io::copy(&mut File::open(&path)?, &mut hash)?;
        return Ok(Package {
            channel: "file".into(),
            version: path.display().to_string(),
            asset: path.display().to_string(),
            built: String::new(),
            sha256: Some(format!("{:x}", hash.finalize())),
            location: Location::Local(path),
        });
    }
    let client = client()?;
    if let Source::Url(input) = source {
        let url = http_url(input)?;
        let name = url.path().rsplit('/').next().unwrap_or_default();
        let sums =
            manifest(&client, url.join("SHA256SUMS")?).context(t!("pkg_http").into_owned())?;
        let sha256 = sums
            .as_deref()
            .and_then(|s| {
                sums_entries(s)
                    .find(|(file, _)| *file == name)
                    .map(|(_, hash)| valid_hash(hash))
            })
            .transpose()?;
        ensure!(sums.is_none() || sha256.is_some(), "{}", t!("pkg_manifest"));
        return Ok(Package {
            asset: crate::service::masked(Some(input)),
            built: String::new(),
            channel: "url".into(),
            version: crate::service::masked(Some(input)),
            sha256,
            location: Location::Remote(url),
        });
    }

    let prefix = prefix(proxy)?;
    let releases = format!("{prefix}{RELEASES}");
    let api = format!("{prefix}{API}");
    let get_release = |tag: &str| -> reqwest::Result<Release> {
        let endpoint = if tag.is_empty() {
            "latest".into()
        } else {
            format!("tags/{tag}")
        };
        client
            .get(format!("{api}/{endpoint}"))
            .send()?
            .error_for_status()?
            .json()
    };
    let (channel, tag, mut release) = match source {
        Source::Release => ("release", String::new(), None),
        Source::Nightly => {
            let release = match get_release("nightly") {
                Ok(release) => Some(release),
                Err(_) if !proxy.is_empty() => None,
                Err(error) => return Err(error).context(t!("pkg_http").into_owned()),
            };
            ("nightly", "nightly".to_owned(), release)
        }
        Source::Prerelease => {
            let release = select_prerelease(list(&client, &api)?, script == Some(true))?;
            (
                "prerelease",
                normalize_tag(&release.tag_name)?,
                Some(release),
            )
        }
        Source::Tag(tag) => ("tag", normalize_tag(tag)?, None),
        Source::File(_) | Source::Url(_) => unreachable!(),
    };

    let sums = manifest(
        &client,
        http_url(&download_url(&releases, &tag, "SHA256SUMS"))?,
    )
    .context(t!("pkg_http").into_owned())?;
    if sums.is_none() {
        ensure!(script != Some(false), "{}", t!("pkg_nohash"));
        if release.is_none() {
            release = Some(get_release(&tag).context(t!("pkg_http").into_owned())?);
        }
    }
    let (name, version, sha256) = find_asset(sums.as_deref(), release.as_ref(), platform)?;
    check_version(&version)?;
    let built = release
        .as_ref()
        .and_then(|r| r.assets.iter().find(|a| a.name == name))
        .map(|a| a.updated_at.clone())
        .unwrap_or_default();
    let url = http_url(&download_url(&releases, &tag, name))?;
    Ok(Package {
        asset: name.into(),
        built,
        channel: channel.into(),
        version: version.to_string(),
        sha256,
        location: Location::Remote(url),
    })
}

// Signed URLs often include credentials in the authority or query.
fn display_url(url: &Url) -> String {
    let mut url = url.clone();
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

impl Package {
    /// Return the verified core version, actual archive hash and staged names.
    pub fn extract(&self, dir: &Path) -> Result<(String, String, Vec<String>)> {
        let mut archive = tempfile::tempfile_in(dir).context(t!("pkg_stage").into_owned())?;
        crate::jobs::step("fetch_zip");
        match &self.location {
            Location::Local(path) => {
                let mut input = File::open(path).context(t!("pkg_stage").into_owned())?;
                let size = HumanBytes(input.metadata()?.len());
                ui::info(&t!("pkg_source", source = path.display(), size = size));
                io::copy(&mut input, &mut archive).context(t!("pkg_stage").into_owned())?;
            }
            Location::Remote(url) => {
                let client = client()?;
                let source = display_url(url);
                if self.channel == "url" {
                    ui::info(&t!("pkg_custom", url = source));
                } else {
                    ui::info(&t!("pkg_download", url = source, version = &self.version));
                }
                for retry in 0..=5 {
                    match download(&client, url, &mut archive, retry) {
                        Ok(()) => break,
                        Err(error)
                            if retry == 5
                                || !error.is::<reqwest::Error>() && !error.is::<io::Error>() =>
                        {
                            return Err(error).context(t!("pkg_failed").into_owned());
                        }
                        Err(_) => {
                            ui::warn(&t!("pkg_retry", retry = retry + 1));
                            std::thread::sleep(Duration::from_secs(retry + 1));
                        }
                    }
                }
            }
        }

        archive.rewind()?;
        crate::jobs::step("hash_zip");
        let mut hasher = Sha256::new();
        io::copy(&mut archive, &mut hasher)?;
        let hash = format!("{:x}", hasher.finalize());
        if let Some(expected) = &self.sha256 {
            ensure!(
                &hash == expected,
                "{}",
                t!("pkg_mismatch", expected = expected, actual = &hash)
            );
        }

        archive.rewind()?;
        crate::jobs::step("extract_zip");
        let files = unpack(archive, dir).context(t!("pkg_unpack").into_owned())?;
        let output = Command::new(dir.join(CORE))
            .arg("--version")
            .output()
            .context(t!("pkg_version").into_owned())?;
        ensure!(output.status.success(), "{}", t!("pkg_version"));
        let output = String::from_utf8_lossy(&output.stdout);
        let mut version = core_version(&output)?;
        if matches!(
            self.channel.as_str(),
            "release" | "tag" | "prerelease" | "nightly"
        ) {
            // Keep prerelease identifiers, but allow the revision/date suffix
            // appended by EasyTier builds to the core version.
            ensure!(
                output.split_whitespace().any(|word| {
                    let word = word.strip_prefix('v').unwrap_or(word);
                    word.strip_prefix(&self.version).is_some_and(|suffix| {
                        suffix.is_empty() || suffix.starts_with(['-', '+', '~'])
                    })
                }),
                "{}",
                t!("pkg_version")
            );
            version = Version::parse(&self.version)?;
        }
        ui::info(&t!("pkg_ready", version = &version, hash = &hash));
        Ok((version.to_string(), hash, files))
    }
}

/// EasyTier appends a git revision and build date, sometimes followed by '~'.
fn core_version(output: &str) -> Result<Version> {
    let version = output
        .split_whitespace()
        .find_map(|word| {
            let word = word.strip_prefix('v').unwrap_or(word);
            Version::parse(word.split(['-', '+']).next()?).ok()
        })
        .context(t!("pkg_version").into_owned())?;
    check_version(&version)?;
    Ok(version)
}

fn download(client: &Client, url: &Url, archive: &mut File, retry: u64) -> Result<()> {
    let mut done = archive.seek(SeekFrom::End(0))?;
    let mut request = client.get(url.clone()).timeout(Duration::from_secs(600));
    if done > 0 {
        request = request.header(RANGE, format!("bytes={done}-"));
    }
    let mut response = request.send()?;
    if response.status() == StatusCode::RANGE_NOT_SATISFIABLE {
        archive.set_len(0)?;
    }
    let total = if response.status() == StatusCode::PARTIAL_CONTENT {
        let range = response
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix(&format!("bytes {done}-")))
            .and_then(|h| h.split_once('/'))
            .and_then(|(end, total)| {
                let end = end.parse::<u64>().ok()?;
                let total = total.parse::<u64>().ok()?;
                (done <= end
                    && end < total
                    && response
                        .content_length()
                        .is_none_or(|n| n == end - done + 1))
                .then_some(total)
            })
            .context(t!("pkg_range").into_owned())?;
        Some(range)
    } else {
        response.error_for_status_ref()?;
        // Servers without Range support return the entire archive.
        archive.set_len(0)?;
        archive.rewind()?;
        done = 0;
        response.content_length()
    };

    let size = total
        .map(|s| HumanBytes(s).to_string())
        .unwrap_or_else(|| "?".into());
    ui::info(&t!("pkg_size", size = size));
    let progress = io::stderr().is_terminal().then(|| {
        let progress = ProgressBar::new(total.unwrap_or_default());
        progress.set_style(
            ProgressStyle::with_template(if total.is_some() {
                "[{bar:36.green/dim}] {bytes}/{total_bytes} {bytes_per_sec}"
            } else {
                "{spinner} {bytes} {bytes_per_sec}"
            })
            .unwrap(),
        );
        progress
    });
    let mut buffer = vec![0; 256 << 10];
    const INTERVAL: u64 = 10 << 20;
    let mut next = done / INTERVAL + 1;
    loop {
        let count = response.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        archive.write_all(&buffer[..count])?;
        done += count as u64;
        crate::jobs::progress(done, total.unwrap_or_default(), retry);
        if let Some(bar) = &progress {
            bar.set_position(done);
        } else if done / INTERVAL >= next {
            ui::info(&t!("pkg_progress", size = HumanBytes(done)));
            next += 1;
        }
    }
    if let Some(bar) = progress {
        bar.finish_and_clear();
    }
    if total.is_some_and(|total| total != done) {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    Ok(())
}

pub fn program(name: &str) -> bool {
    name == CORE
        || name == CLI
        || cfg!(windows)
            && matches!(
                name,
                "wintun.dll"
                    | "Packet.dll"
                    | "WinDivert.dll"
                    | "WinDivert32.sys"
                    | "WinDivert64.sys"
            )
}

/// Walk entries at any depth, flattening only known regular files. Web
/// binaries and archive-supplied paths never enter the installation tree.
fn unpack(archive: File, dir: &Path) -> Result<Vec<String>> {
    let mut zip = zip::ZipArchive::new(archive)?;
    let mut names = Vec::new();
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index)?;
        if !entry.is_file() {
            continue;
        }
        let path = entry
            .enclosed_name()
            .context(t!("pkg_unpack").into_owned())?;
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !program(name) {
            continue;
        }
        let mut output = File::create_new(dir.join(name))?;
        io::copy(&mut entry, &mut output)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            output.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        names.push(name.to_owned());
    }
    for required in [CORE, CLI] {
        ensure!(names.iter().any(|n| n == required), "{}", t!("pkg_unpack"));
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    const HASH: &str = "5778924eea15fc83f5019cbc26f578bb7d20e9e597c9306244d3561304b1329f";

    #[test]
    fn platform_names() {
        assert_eq!(
            platform("freebsd", "x86_64").unwrap(),
            "freebsd-13.2-x86_64"
        );
        assert!(platform("freebsd", "aarch64").is_err());
        assert!(platform("linux", "mips").is_err());
        assert_eq!(
            arm_package("armv7l", "Features : vfpv3 neon"),
            Some("linux-armv7hf")
        );
        assert_eq!(arm_package("armv6l", ""), Some("linux-arm"));
    }

    #[test]
    fn nightly_uses_tag_instead_of_archive_version() {
        let name = "easytier-freebsd-13.2-x86_64-v2.7.2.zip";
        let sums = format!("{HASH}  easytier-linux-arm-v2.7.2.zip\r\n{HASH} *{name}\r\n");
        let (file, version, hash) = find_asset(Some(&sums), None, "freebsd-13.2-x86_64").unwrap();
        assert_eq!(file, name);
        assert_eq!(hash.as_deref(), Some(HASH));
        assert_eq!(version, Version::new(2, 7, 2));
        assert_eq!(
            download_url(RELEASES, "nightly", file),
            format!("{RELEASES}/download/nightly/{name}")
        );
        assert_eq!(
            download_url(RELEASES, "", "SHA256SUMS"),
            format!("{RELEASES}/latest/download/SHA256SUMS")
        );
        assert!(find_asset(Some(&sums), None, "linux-armhf").is_err());
    }

    #[test]
    fn only_missing_manifest_permits_asset_fallback() {
        let name = "easytier-linux-x86_64-v2.7.2.zip";
        let release = Release {
            tag_name: "v2.7.2".into(),
            draft: false,
            prerelease: false,
            published_at: String::new(),
            assets: vec![Asset {
                name: name.into(),
                updated_at: String::new(),
            }],
        };
        let asset = |sums| find_asset(sums, Some(&release), "linux-x86_64");
        assert_eq!(asset(None).unwrap(), (name, Version::new(2, 7, 2), None));
        assert!(asset(Some("")).is_err());
        assert!(asset(Some(&format!("invalid  {name}"))).is_err());
    }

    #[test]
    fn version_bounds_and_git_suffix() {
        assert_eq!(normalize_tag("2.7.0").unwrap(), "v2.7.0");
        assert_eq!(normalize_tag("custom-tag").unwrap(), "custom-tag");
        assert!(normalize_tag("v2.6.4").is_err());
        assert_eq!(
            core_version("easytier-core 2.7.2-d2772dc0-20261223~").unwrap(),
            Version::new(2, 7, 2)
        );
        assert!(core_version("easytier-core 2.6.4").is_err());
    }

    #[test]
    fn local_archive_is_bound_to_the_reviewed_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update.zip");
        std::fs::write(&path, b"reviewed").unwrap();
        let pkg = lookup(&Source::File(path.clone()), "linux-x86_64", "", None).unwrap();
        assert!(matches!(pkg.location,Location::Local(ref p) if p.is_absolute()));
        std::fs::write(path, b"changed").unwrap();
        let err = pkg.extract(dir.path()).unwrap_err();
        assert!(err.to_string().contains(pkg.sha256.as_ref().unwrap()));
    }

    #[test]
    fn preview_list_excludes_drafts_and_nightly_and_limits_results() {
        let releases = (0..16)
            .map(|i| Release {
                tag_name: if i == 2 {
                    "nightly".into()
                } else {
                    format!("v2.7.{i}")
                },
                draft: i == 0,
                prerelease: i != 1,
                published_at: String::new(),
                assets: vec![],
            })
            .collect();
        let choices = filter_pre(releases).unwrap();
        assert_eq!(choices.len(), 10);
        assert_eq!(choices[0].tag_name, "v2.7.3");
    }
}
