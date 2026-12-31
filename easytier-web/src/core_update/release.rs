//! Official releases, looked up and downloaded from GitHub.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use anyhow::{Context as _, ensure};
use easytier::remote_update::{MAX_PACKAGE_SIZE, ReleaseVersion};
use sha2::{Digest as _, Sha256};
use tokio::sync::OnceCell;

const RELEASES_URL: &str = "https://api.github.com/repos/EasyTier/EasyTier/releases";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// GitHub allows 60 anonymous requests per hour and address.
const LOOKUP_TTL: Duration = Duration::from_secs(10 * 60);
const FAILED_LOOKUP_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub size: u64,
    pub sha256: String,
    pub(super) url: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Release {
    pub version: ReleaseVersion,
    /// Release notes for people to read.
    pub page_url: String,
    /// Release zips by file name.
    packages: HashMap<String, Package>,
}

#[derive(serde::Deserialize)]
struct ReleaseJson {
    tag_name: String,
    html_url: String,
    assets: Vec<AssetJson>,
}

#[derive(serde::Deserialize)]
struct AssetJson {
    name: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}

impl TryFrom<ReleaseJson> for Release {
    type Error = anyhow::Error;

    fn try_from(json: ReleaseJson) -> Result<Self, Self::Error> {
        let version = json.tag_name.strip_prefix('v').unwrap_or(&json.tag_name);
        Ok(Self {
            version: version.parse()?,
            page_url: json.html_url,
            packages: json
                .assets
                .into_iter()
                .filter_map(|asset| {
                    let package = Package {
                        size: asset.size,
                        sha256: asset.digest?.strip_prefix("sha256:")?.to_owned(),
                        url: asset.browser_download_url,
                    };
                    Some((asset.name, package))
                })
                .collect(),
        })
    }
}

impl Release {
    pub fn package(&self, artifact: &str) -> anyhow::Result<&Package> {
        let name = self.version.package_name(artifact);
        self.packages
            .get(&name)
            .with_context(|| format!("release {} has no verifiable {name}", self.version))
    }
}

struct Lookup {
    expires_at: Instant,
    result: Result<Arc<Release>, String>,
}

type PackageCell = OnceCell<Vec<u8>>;

/// A downloaded package. It is shared by all devices that need it at the same
/// time and forgotten afterwards.
#[derive(Debug, Clone)]
pub struct PackageData(Arc<PackageCell>);

impl PackageData {
    pub fn bytes(&self) -> &[u8] {
        self.0.get().map(Vec::as_slice).unwrap_or_default()
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Arc::new(OnceCell::from(bytes)))
    }
}

pub struct Releases {
    api_url: String,
    /// Looked up releases, with the latest one under `None`. Locked during a
    /// lookup, so that simultaneous requests cause only one.
    lookups: tokio::sync::Mutex<HashMap<Option<ReleaseVersion>, Lookup>>,
    /// Downloads in use, by digest.
    downloads: Mutex<HashMap<String, Weak<PackageCell>>>,
}

impl Default for Releases {
    fn default() -> Self {
        Self::new(RELEASES_URL.to_owned())
    }
}

impl Releases {
    pub(super) fn new(api_url: String) -> Self {
        Self {
            api_url,
            lookups: Default::default(),
            downloads: Default::default(),
        }
    }

    pub async fn latest(&self) -> anyhow::Result<Arc<Release>> {
        self.lookup(None).await
    }

    pub async fn find(&self, version: ReleaseVersion) -> anyhow::Result<Arc<Release>> {
        self.lookup(Some(version)).await
    }

    async fn lookup(&self, version: Option<ReleaseVersion>) -> anyhow::Result<Arc<Release>> {
        let mut lookups = self.lookups.lock().await;
        let now = Instant::now();
        lookups.retain(|_, lookup| lookup.expires_at > now);
        if let Some(lookup) = lookups.get(&version) {
            return lookup.result.clone().map_err(anyhow::Error::msg);
        }
        let result = self.fetch(version).await.map_err(|error| {
            tracing::warn!(error = %format_args!("{error:#}"), "failed to look up a release");
            format!("{error:#}")
        });
        let ttl = if result.is_ok() {
            LOOKUP_TTL
        } else {
            FAILED_LOOKUP_TTL
        };
        lookups.insert(
            version,
            Lookup {
                expires_at: Instant::now() + ttl,
                result: result.clone(),
            },
        );
        result.map_err(anyhow::Error::msg)
    }

    async fn fetch(&self, version: Option<ReleaseVersion>) -> anyhow::Result<Arc<Release>> {
        let url = match version {
            Some(version) => format!("{}/tags/v{version}", self.api_url),
            None => format!("{}/latest", self.api_url),
        };
        let release: Release = http_client()?
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .context("failed to look up the release")?
            .json::<ReleaseJson>()
            .await
            .context("failed to read the release")?
            .try_into()?;
        ensure!(
            version.is_none_or(|version| version == release.version),
            "got release {} instead",
            release.version
        );
        Ok(Arc::new(release))
    }

    /// Answers later lookups of this version without asking GitHub.
    #[cfg(test)]
    pub(super) async fn remember(&self, version: ReleaseVersion, artifact: &str, package: Package) {
        let release = Release {
            version,
            page_url: String::new(),
            packages: HashMap::from([(version.package_name(artifact), package)]),
        };
        let lookup = Lookup {
            expires_at: Instant::now() + LOOKUP_TTL,
            result: Ok(Arc::new(release)),
        };
        self.lookups.lock().await.insert(Some(version), lookup);
    }

    /// Downloads a package, or joins a download that is already running.    /// Progress is reported only for downloads started by this call.
    pub async fn download(
        &self,
        package: &Package,
        progress: impl Fn(u64),
    ) -> anyhow::Result<PackageData> {
        let cell = {
            let mut downloads = self.downloads.lock().unwrap();
            downloads.retain(|_, cell| cell.strong_count() > 0);
            match downloads.get(&package.sha256).and_then(Weak::upgrade) {
                Some(cell) => cell,
                None => {
                    let cell = Arc::new(PackageCell::new());
                    downloads.insert(package.sha256.clone(), Arc::downgrade(&cell));
                    cell
                }
            }
        };
        cell.get_or_try_init(|| fetch_package(package, progress))
            .await
            .with_context(|| format!("failed to download {}", package.url))?;
        Ok(PackageData(cell))
    }
}

async fn fetch_package(package: &Package, progress: impl Fn(u64)) -> anyhow::Result<Vec<u8>> {
    ensure!(package.size <= MAX_PACKAGE_SIZE, "the package is too large");
    let mut response = http_client()?
        .get(&package.url)
        .send()
        .await?
        .error_for_status()?;
    let mut data = Vec::with_capacity(package.size as usize);
    while let Some(chunk) = response.chunk().await? {
        data.extend_from_slice(&chunk);
        ensure!(
            data.len() as u64 <= package.size,
            "the package is larger than announced"
        );
        progress(data.len() as u64);
    }
    ensure!(
        format!("{:x}", Sha256::digest(&data)) == package.sha256,
        "the package does not match its SHA-256 digest"
    );
    Ok(data)
}

fn http_client() -> anyhow::Result<reqwest::Client> {
    // GitHub rejects requests without a user agent.
    Ok(reqwest::Client::builder()
        .user_agent("easytier-web")
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()?)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
    use serde_json::json;

    use super::*;

    const PACKAGE: &[u8] = b"a release package";

    #[derive(Clone, Default)]
    struct Requests {
        lookups: Arc<AtomicUsize>,
        downloads: Arc<AtomicUsize>,
    }

    /// Serves release 2.8.0 the way GitHub does.
    async fn serve_releases(digest: String) -> (Releases, Requests) {
        easytier::utils::init_crypto_provider();
        let requests = Requests::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let release = json!({
            "tag_name": "v2.8.0",
            "html_url": "https://example.com/notes",
            "assets": [
                {
                    "name": "easytier-linux-x86_64-v2.8.0.zip",
                    "size": PACKAGE.len(),
                    "digest": digest,
                    "browser_download_url": format!("{base}/package.zip"),
                },
                {
                    "name": "easytier-linux-arm-v2.8.0.zip",
                    "size": 1,
                    "digest": null,
                    "browser_download_url": format!("{base}/package.zip"),
                },
            ],
        });
        let lookup = move |State(requests): State<Requests>| {
            requests.lookups.fetch_add(1, Ordering::Relaxed);
            let release = release.clone();
            async move { Json(release) }
        };
        let app = Router::new()
            .route("/releases/latest", get(lookup.clone()))
            .route("/releases/tags/v2.8.0", get(lookup.clone()))
            .route("/releases/tags/v2.7.9", get(lookup))
            .route(
                "/package.zip",
                get(|State(requests): State<Requests>| async move {
                    requests.downloads.fetch_add(1, Ordering::Relaxed);
                    // Leave time for other requests to join this download.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    (StatusCode::OK, PACKAGE)
                }),
            )
            .with_state(requests.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Releases::new(format!("{base}/releases")), requests)
    }

    fn digest() -> String {
        format!("sha256:{:x}", Sha256::digest(PACKAGE))
    }

    #[tokio::test]
    async fn lookups_are_cached_and_checked() {
        let (releases, requests) = serve_releases(digest()).await;

        let latest = releases.latest().await.unwrap();
        releases.latest().await.unwrap();
        assert_eq!(latest.version, "2.8.0".parse().unwrap());
        assert_eq!(latest.page_url, "https://example.com/notes");
        assert_eq!(requests.lookups.load(Ordering::Relaxed), 1);

        let package = latest.package("linux-x86_64").unwrap();
        assert_eq!(package.size, PACKAGE.len() as u64);
        // Without a digest there is nothing to verify a package against.
        assert!(latest.package("linux-arm").is_err());
        assert!(latest.package("windows-x86_64").is_err());

        releases.find("2.8.0".parse().unwrap()).await.unwrap();
        let error = releases.find("2.7.9".parse().unwrap()).await.unwrap_err();
        assert!(error.to_string().contains("got release 2.8.0 instead"));
        // A failure is remembered as well, but not for the other versions.
        releases.find("2.7.9".parse().unwrap()).await.unwrap_err();
        assert_eq!(requests.lookups.load(Ordering::Relaxed), 3);
        releases.find("2.6.0".parse().unwrap()).await.unwrap_err();
    }

    #[tokio::test]
    async fn simultaneous_downloads_are_shared_and_then_released() {
        let (releases, requests) = serve_releases(digest()).await;
        let release = releases.latest().await.unwrap();
        let package = release.package("linux-x86_64").unwrap();
        let received = Mutex::new(0);

        let (first, second) = tokio::join!(
            releases.download(package, |bytes| *received.lock().unwrap() = bytes),
            releases.download(package, |_| {}),
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_eq!(first.bytes(), PACKAGE);
        assert_eq!(second.bytes(), PACKAGE);
        assert_eq!(*received.lock().unwrap(), PACKAGE.len() as u64);
        assert_eq!(requests.downloads.load(Ordering::Relaxed), 1);

        drop((first, second));
        releases.download(package, |_| {}).await.unwrap();
        assert_eq!(requests.downloads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_package_that_does_not_match_its_digest_is_rejected() {
        let (releases, _) = serve_releases(format!("sha256:{}", "0".repeat(64))).await;
        let release = releases.latest().await.unwrap();
        let package = release.package("linux-x86_64").unwrap();
        let error = releases.download(package, |_| {}).await.unwrap_err();
        assert!(format!("{error:#}").contains("SHA-256"));
    }
}
