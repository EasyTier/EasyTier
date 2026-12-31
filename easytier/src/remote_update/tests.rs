use std::{collections::HashSet, fs, io::Write as _, path::Path};

use sha2::{Digest as _, Sha256};
use zip::{ZipWriter, write::SimpleFileOptions};

use super::*;

const ARTIFACT: &str = "test-artifact";
const NEW_VERSION: &str = "999.0.1";

fn zip_package(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, content) in files {
        zip.start_file(
            format!("easytier-{ARTIFACT}/{name}"),
            SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn request(package: &[u8]) -> StartUpdateRequest {
    StartUpdateRequest {
        update_id: "update".to_owned(),
        version: NEW_VERSION.to_owned(),
        source: PackageSource::ConfigServer.into(),
        package_size: package.len() as u64,
        package_sha256: format!("{:x}", Sha256::digest(package)),
    }
}

fn updater(
    program: &Path,
    support: RemoteUpdateSupport,
) -> (RemoteUpdater, oneshot::Receiver<PendingRestart>) {
    let program = Program {
        path: program.to_owned(),
        args: vec!["--old-option".into()],
    };
    RemoteUpdater::with_program(program, support)
}

fn full_support() -> RemoteUpdateSupport {
    RemoteUpdateSupport {
        artifact: ARTIFACT.to_owned(),
        allow_download: true,
        allow_delivery: true,
        blocker: Blocker::None.into(),
    }
}

/// Serves a package, and fails the first time that any chunk is requested.
struct FlakyReader {
    package: Vec<u8>,
    seen: Mutex<HashSet<u64>>,
}

impl FlakyReader {
    fn new(package: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            package: package.to_owned(),
            seen: Mutex::default(),
        })
    }
}

#[async_trait::async_trait]
impl UpdatePackageReader for FlakyReader {
    async fn read_chunk(
        &self,
        update_id: &str,
        offset: u64,
        length: u32,
        _: Duration,
    ) -> anyhow::Result<Vec<u8>> {
        assert_eq!(update_id, "update");
        ensure!(!self.seen.lock().unwrap().insert(offset), "packet lost");
        let start = offset as usize;
        Ok(self.package[start..start + length as usize].to_vec())
    }
}

#[test]
fn release_versions_have_one_spelling() {
    let version: ReleaseVersion = "2.10.3".parse().unwrap();
    assert!(version > "2.9.30".parse().unwrap());
    assert_eq!(
        version.package_name("linux-x86_64"),
        "easytier-linux-x86_64-v2.10.3.zip"
    );
    assert_eq!(
        ReleaseVersion::of_build("2.10.3-d2b7731a~").unwrap(),
        version
    );
    for invalid in [
        "",
        "2.10",
        "2.10.3.1",
        "v2.10.3",
        "2.10.3-rc1",
        "02.10.3",
        "+2.10.3",
        "2.10.3/..",
        " 2.10.3",
    ] {
        assert!(invalid.parse::<ReleaseVersion>().is_err(), "{invalid:?}");
    }
}

#[test]
fn requests_beyond_what_the_owner_allowed_are_refused() {
    let request = request(b"package");
    let check = |support: RemoteUpdateSupport, request: &StartUpdateRequest| {
        updater(Path::new("easytier-core"), support)
            .0
            .check_request(request)
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    let release = StartUpdateRequest {
        source: PackageSource::Release.into(),
        ..request.clone()
    };
    let download_only = RemoteUpdateSupport {
        allow_delivery: false,
        ..full_support()
    };
    let disabled = RemoteUpdateSupport {
        blocker: Blocker::Disabled.into(),
        ..Default::default()
    };

    assert_eq!(check(full_support(), &request), Ok(()));
    assert_eq!(check(full_support(), &release), Ok(()));
    assert_eq!(check(download_only.clone(), &release), Ok(()));
    assert!(check(download_only, &request).is_err());
    assert!(check(disabled.clone(), &request).is_err());
    assert!(check(disabled, &release).is_err());

    for (name, invalid) in [
        ("running version", {
            StartUpdateRequest {
                version: CURRENT_VERSION.to_owned(),
                ..request.clone()
            }
        }),
        ("downgrade", {
            StartUpdateRequest {
                version: "1.0.0".to_owned(),
                ..request.clone()
            }
        }),
        ("path in version", {
            StartUpdateRequest {
                version: "999.0.1/../../other".to_owned(),
                ..request.clone()
            }
        }),
        ("no id", {
            StartUpdateRequest {
                update_id: String::new(),
                ..request.clone()
            }
        }),
        ("empty package", {
            StartUpdateRequest {
                package_size: 0,
                ..request.clone()
            }
        }),
        ("huge package", {
            StartUpdateRequest {
                package_size: MAX_PACKAGE_SIZE + 1,
                ..request.clone()
            }
        }),
        ("bad digest", {
            StartUpdateRequest {
                package_sha256: "abc".to_owned(),
                ..request.clone()
            }
        }),
    ] {
        assert!(check(full_support(), &invalid).is_err(), "{name}");
    }
}

#[tokio::test]
async fn pulling_survives_lost_chunks_and_verifies_the_package() {
    let directory = tempfile::tempdir().unwrap();
    let package: Vec<u8> = (0..100_000u32).map(|i| (i * 7 / 3) as u8).collect();
    let request = request(&package);
    let version = NEW_VERSION.parse().unwrap();
    let expected = |size, digest: &str| package::Expected::new(version, size, digest).unwrap();
    let pull = async |name: &str, expected: package::Expected| {
        let path = directory.path().join(name);
        let progress = Mutex::new(Vec::new());
        let result = package::pull(
            &expected,
            "update",
            FlakyReader::new(&package),
            &path,
            |received| progress.lock().unwrap().push(received),
        )
        .await;
        (result, path, progress.into_inner().unwrap())
    };

    let digest = request.package_sha256.to_uppercase();
    let (result, path, progress) = pull("good", expected(request.package_size, &digest)).await;
    result.unwrap();
    assert_eq!(fs::read(path).unwrap(), package);
    assert!(progress.is_sorted());
    assert_eq!(progress.last(), Some(&request.package_size));

    let (result, ..) = pull("bad", expected(request.package_size, &"0".repeat(64))).await;
    assert!(result.unwrap_err().to_string().contains("SHA-256"));
}

#[test]
fn files_are_replaced_together_and_can_be_restored() {
    let directory = tempfile::tempdir().unwrap();
    let suffix = std::env::consts::EXE_SUFFIX;
    let file = |name: &str| directory.path().join(format!("{name}{suffix}"));
    // The program may have been renamed by whoever installed it.
    let (core, cli) = (file("my-core"), file("easytier-cli"));
    fs::write(&core, "old core").unwrap();
    fs::write(&cli, "old cli").unwrap();
    fs::write(file("my-core").with_extension("txt"), "unrelated").unwrap();
    fs::write(backup(&core, "1.2.3"), "older core").unwrap();
    let core_entry = format!("easytier-core{suffix}");
    let cli_entry = format!("easytier-cli{suffix}");
    let web_entry = format!("easytier-web{suffix}");
    let package = zip_package(&[
        (&core_entry, b"new core"),
        (&cli_entry, b"new cli"),
        (&web_entry, b"new web"),
        ("../../escape.dll", b"escape"),
    ]);

    let staged = |package: &[u8]| {
        let staging = install::create_staging_dir(&core).unwrap();
        let zip = staging.path().join("package.zip");
        fs::write(&zip, package).unwrap();
        let root = format!("easytier-{ARTIFACT}");
        let staged = install::extract(&zip, &root, staging.path(), &core);
        (staging, staged)
    };
    let (staging, files) = staged(&package);
    let installed = files.unwrap().install("2.0.0").unwrap();
    drop(staging);

    let read = |path: &Path| fs::read_to_string(path).unwrap();
    assert_eq!(read(&core), "new core");
    assert_eq!(read(&cli), "new cli");
    assert_eq!(read(&backup(&core, "2.0.0")), "old core");
    assert_eq!(read(&backup(&cli, "2.0.0")), "old cli");
    // Only the previous version is kept, and nothing else is touched.
    assert!(!backup(&core, "1.2.3").exists());
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 5);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // The mode is taken from the replaced file.
        let mode = fs::metadata(&core).unwrap().permissions().mode();
        let old_mode = fs::metadata(backup(&core, "2.0.0")).unwrap();
        assert_eq!(mode, old_mode.permissions().mode());
    }

    installed.roll_back();
    assert_eq!(read(&core), "old core");
    assert_eq!(read(&cli), "old cli");

    let (_staging, files) = staged(&zip_package(&[(&cli_entry, b"new cli")]));
    let error = files.err().unwrap().to_string();
    assert!(error.contains(&core_entry), "{error}");
    assert_eq!(read(&cli), "old cli");
}

fn backup(path: &Path, version: &str) -> PathBuf {
    let name = path.file_name().unwrap().to_str().unwrap();
    path.with_file_name(format!("{name}.{version}.bak"))
}

#[cfg(unix)]
mod with_programs {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// Behaves like the parts of easytier-core that an update relies on.
    fn program(version: &str, option: &str) -> Vec<u8> {
        format!(
            r#"#!/bin/sh
case "$*" in
    --version) echo "easytier-core {version}-d2b7731a" ;;
    "{option} --gen-autocomplete bash") echo completions ;;
    *) echo "error: unexpected argument '$1' found" >&2; exit 2 ;;
esac
"#
        )
        .into_bytes()
    }

    fn install_old(directory: &Path) -> PathBuf {
        let path = directory.join("easytier-core");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
        path
    }

    async fn wait_for_failure(updater: &RemoteUpdater) -> String {
        let failed = async {
            while updater.status().state() != UpdateState::Failed {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), failed)
            .await
            .unwrap();
        updater.status().error
    }

    #[tokio::test]
    async fn an_update_replaces_the_program_and_asks_for_a_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = install_old(directory.path());
        let new_program = program(NEW_VERSION, "--old-option");
        let package = zip_package(&[("easytier-core", &new_program)]);
        let (updater, restart) = updater(&path, full_support());
        assert_eq!(updater.status().state(), UpdateState::Idle);

        updater
            .start(request(&package), FlakyReader::new(&package))
            .unwrap();
        // The config server repeats a request if the answer got lost.
        updater
            .start(request(&package), FlakyReader::new(&package))
            .unwrap();
        let other = StartUpdateRequest {
            update_id: "other".to_owned(),
            ..request(&package)
        };
        assert!(updater.start(other, FlakyReader::new(&package)).is_err());

        tokio::time::timeout(Duration::from_secs(30), restart)
            .await
            .unwrap()
            .unwrap();
        let status = updater.status();
        assert_eq!(status.state(), UpdateState::Restarting);
        assert_eq!(status.received_bytes, package.len() as u64);
        assert_eq!(fs::read(&path).unwrap(), new_program);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(fs::read(backup(&path, CURRENT_VERSION)).unwrap(), b"old");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn a_program_that_would_not_start_is_never_installed() {
        let directory = tempfile::tempdir().unwrap();
        let path = install_old(directory.path());
        let (updater, _restart) = updater(&path, full_support());
        for (id, program, reason) in [
            (
                "removed option",
                program(NEW_VERSION, "--new-option"),
                "unexpected argument '--old-option'",
            ),
            (
                "wrong version",
                program("999.0.2", "--old-option"),
                "does not contain version",
            ),
            (
                "wrong platform",
                b"\x7fELF for another machine".to_vec(),
                "does not run on this device",
            ),
        ] {
            let package = zip_package(&[("easytier-core", &program)]);
            let request = StartUpdateRequest {
                update_id: id.to_owned(),
                ..request(&package)
            };
            let reader = Arc::new(WholeReader(package));
            updater.start(request, reader).unwrap();
            let error = wait_for_failure(&updater).await;
            assert!(error.contains(reason), "{id}: {error}");
            assert_eq!(fs::read(&path).unwrap(), b"old");
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        }
    }

    struct WholeReader(Vec<u8>);

    #[async_trait::async_trait]
    impl UpdatePackageReader for WholeReader {
        async fn read_chunk(
            &self,
            _: &str,
            offset: u64,
            length: u32,
            _: Duration,
        ) -> anyhow::Result<Vec<u8>> {
            let start = offset as usize;
            Ok(self.0[start..start + length as usize].to_vec())
        }
    }
}
