//! Finds out whether this process can be replaced and restarted at all.

use std::path::Path;

use easytier_proto::web::remote_update_support::Blocker;

use super::{RELEASE_ARTIFACT, RemoteUpdateOptions, install};

pub(super) fn find_blocker(program: &Path, options: &RemoteUpdateOptions) -> Blocker {
    if RELEASE_ARTIFACT.is_empty() {
        Blocker::NoRelease
    } else if in_container() {
        Blocker::InContainer
    } else if options.config_from_stdin {
        Blocker::ConfigFromStdin
    } else if has_file_capabilities(program) {
        Blocker::FileCapabilities
    } else if install::create_staging_dir(program).is_err() {
        Blocker::InstallDirNotWritable
    } else if !service_restarts(options) {
        Blocker::ServiceNoRestart
    } else {
        Blocker::None
    }
}

/// Recognizes application containers, whose files come from an image. System
/// containers such as LXC keep their files and are updated like any host.
fn in_container() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let marked = ["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|path| Path::new(path).exists());
    marked
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
        || std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|cgroups| {
            ["/docker", "/kubepods", "/containerd", "/libpod"]
                .iter()
                .any(|name| cgroups.contains(name))
        })
}

/// Capabilities are tied to the file, and restoring them takes a privilege that
/// a core running this way does not have.
#[cfg(target_os = "linux")]
fn has_file_capabilities(program: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    let Ok(path) = std::ffi::CString::new(program.as_os_str().as_bytes()) else {
        return false;
    };
    let name = c"security.capability";
    unsafe { nix::libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) > 0 }
}

#[cfg(not(target_os = "linux"))]
fn has_file_capabilities(_: &Path) -> bool {
    false
}

/// A Windows service restarts by reporting a failure to the service manager.
#[cfg(windows)]
fn service_restarts(options: &RemoteUpdateOptions) -> bool {
    use windows_service::{
        service::{ServiceAccess, ServiceActionType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let Some(name) = &options.service_name else {
        return true;
    };
    let restarts = || -> windows_service::Result<bool> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager.open_service(name, ServiceAccess::QUERY_CONFIG)?;
        let actions = service.get_failure_actions()?.actions.unwrap_or_default();
        Ok(service.get_failure_actions_on_non_crash_failures()?
            && !actions.is_empty()
            && actions
                .iter()
                .all(|action| action.action_type == ServiceActionType::Restart))
    };
    restarts().unwrap_or(false)
}

#[cfg(not(windows))]
fn service_restarts(_: &RemoteUpdateOptions) -> bool {
    true
}
