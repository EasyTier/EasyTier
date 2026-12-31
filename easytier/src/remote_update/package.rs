//! Obtains a release package and verifies it.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, ensure};
use easytier_core::management::UpdatePackageReader;
use futures::{StreamExt as _, TryStreamExt as _, stream};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;

use super::ReleaseVersion;

/// Several times the size of the largest release package.
pub const MAX_PACKAGE_SIZE: u64 = 256 * 1024 * 1024;

const RELEASE_URL: &str = "https://github.com/EasyTier/EasyTier/releases/download";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(60);

// An RPC message over UDP is split into packets that are not retransmitted, so
// one lost packet costs a whole chunk. Keep chunks small and few in flight.
const CHUNK_SIZE: u32 = 16 * 1024;
const CHUNKS_IN_FLIGHT: usize = 4;
const CHUNK_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
const CHUNK_RETRY_DELAY: Duration = Duration::from_millis(500);
/// Long enough to lose the config server and connect to it again.
const CHUNK_RETRY_WINDOW: Duration = Duration::from_secs(120);

/// What the config server announced about the package.
#[derive(Debug)]
pub(super) struct Expected {
    pub(super) version: ReleaseVersion,
    size: u64,
    sha256: String,
}

impl Expected {
    pub(super) fn new(version: ReleaseVersion, size: u64, sha256: &str) -> anyhow::Result<Self> {
        ensure!(
            (1..=MAX_PACKAGE_SIZE).contains(&size),
            "invalid package size {size}"
        );
        ensure!(
            sha256.len() == 64 && sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid package digest"
        );
        Ok(Self {
            version,
            size,
            sha256: sha256.to_ascii_lowercase(),
        })
    }
}

/// Writes a package to disk and accepts it only if it is what was announced.
struct Writer<'a, P> {
    file: tokio::fs::File,
    expected: &'a Expected,
    hasher: Sha256,
    received: u64,
    progress: P,
}

impl<'a, P: Fn(u64)> Writer<'a, P> {
    async fn create(path: &Path, expected: &'a Expected, progress: P) -> anyhow::Result<Self> {
        Ok(Self {
            file: tokio::fs::File::create_new(path)
                .await
                .context("failed to create the package file")?,
            expected,
            hasher: Sha256::new(),
            received: 0,
            progress,
        })
    }

    async fn write(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.received += data.len() as u64;
        ensure!(
            self.received <= self.expected.size,
            "the package is larger than announced"
        );
        self.hasher.update(data);
        self.file
            .write_all(data)
            .await
            .context("failed to store the package")?;
        (self.progress)(self.received);
        Ok(())
    }

    async fn finish(mut self) -> anyhow::Result<()> {
        ensure!(
            self.received == self.expected.size,
            "the package is incomplete: got {} of {} bytes",
            self.received,
            self.expected.size
        );
        ensure!(
            format!("{:x}", self.hasher.finalize()) == self.expected.sha256,
            "the package does not match its SHA-256 digest"
        );
        self.file
            .flush()
            .await
            .context("failed to store the package")
    }
}

/// Downloads an official release. The config server has no say in the address.
pub(super) async fn download_release(
    expected: &Expected,
    artifact: &str,
    path: &Path,
    progress: impl Fn(u64),
) -> anyhow::Result<()> {
    let version = expected.version;
    let name = version.package_name(artifact);
    let client = reqwest::Client::builder()
        .user_agent("easytier-core")
        .https_only(true)
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()?;
    let url = format!("{RELEASE_URL}/v{version}/{name}");
    download(&client, &url, expected, path, progress)
        .await
        .with_context(|| format!("failed to download {url}"))
}

async fn download(
    client: &reqwest::Client,
    url: &str,
    expected: &Expected,
    path: &Path,
    progress: impl Fn(u64),
) -> anyhow::Result<()> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    let mut writer = Writer::create(path, expected, progress).await?;
    while let Some(data) = response.chunk().await? {
        writer.write(&data).await?;
    }
    writer.finish().await
}

/// Pulls the package that the config server offers under `update_id`.
pub(super) async fn pull(
    expected: &Expected,
    update_id: &str,
    reader: Arc<dyn UpdatePackageReader>,
    path: &Path,
    progress: impl Fn(u64),
) -> anyhow::Result<()> {
    let mut writer = Writer::create(path, expected, progress).await?;
    let size = expected.size;
    let mut chunks = stream::iter((0..size).step_by(CHUNK_SIZE as usize))
        .map(|offset| {
            let length = (size - offset).min(CHUNK_SIZE.into()) as u32;
            pull_chunk(reader.as_ref(), update_id, offset, length)
        })
        .buffered(CHUNKS_IN_FLIGHT);
    while let Some(data) = chunks.try_next().await? {
        writer.write(&data).await?;
    }
    drop(chunks);
    writer.finish().await
}

async fn pull_chunk(
    reader: &dyn UpdatePackageReader,
    update_id: &str,
    offset: u64,
    length: u32,
) -> anyhow::Result<Vec<u8>> {
    let started_at = Instant::now();
    let mut timeout = CHUNK_TIMEOUT;
    loop {
        let error = match reader.read_chunk(update_id, offset, length, timeout).await {
            Ok(data) if data.len() == length as usize => return Ok(data),
            Ok(data) => anyhow::anyhow!("got {} of {length} bytes", data.len()),
            Err(error) => error,
        };
        if started_at.elapsed() >= CHUNK_RETRY_WINDOW {
            return Err(error.context("failed to pull the package from the config server"));
        }
        tracing::debug!(%error, offset, "retrying update chunk");
        tokio::time::sleep(CHUNK_RETRY_DELAY).await;
        timeout = (timeout * 2).min(MAX_CHUNK_TIMEOUT);
    }
}
