//! A confirmed plan crosses one private IPC connection. Only the executor
//! touches the installation. Observers can disappear at any point.
use crate::{
    elevate,
    install::{Installation, Plan, read_record},
    package::Package,
    platform::{self, IgnoreInterrupts},
    service::{self, Service},
};
use anyhow::{Result, bail, ensure};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[cfg(unix)]
#[path = "jobs/unix.rs"]
mod ipc;
#[cfg(windows)]
#[path = "jobs/windows.rs"]
mod ipc;

const INTERNAL: &str = "--local-executor";
const STATUS: &str = "status.json";
const LEASE: &str = "executor.lock";
const TIMEOUT: Duration = Duration::from_secs(45);
const MAX_EVENTS: usize = 192;

#[derive(Serialize, Deserialize)]
struct Request {
    id: String,
    app: Installation,
    plan: Plan,
    package: Option<Package>,
    uninstall: Option<bool>,
    home: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Event {
    pub sequence: u64,
    pub at: u64,
    pub key: String,
    pub detail: String,
    pub done: u64,
    pub total: u64,
    pub retry: u64,
    pub failed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    pub dir: PathBuf,
    pub service: String,
    pub action: String,
    pub state: String,
    pub started: u64,
    pub version: String,
    pub running: bool,
    pub events: Vec<Event>,
}

impl Run {
    pub fn active(&self) -> bool {
        self.state == "job_running"
    }
    pub fn path(&self) -> PathBuf {
        ipc::root().join(&self.id)
    }
    fn new(req: &Request) -> Self {
        let action = if req.uninstall.is_some() {
            "remove"
        } else if req.app.files_only {
            "files"
        } else if req.package.is_none() {
            "manage"
        } else if req.app.record.is_some() || req.app.takeover {
            "update"
        } else {
            "install"
        };
        Self {
            id: req.id.clone(),
            dir: req.app.dir.clone(),
            service: req.app.service.name.clone(),
            started: now(),
            action: action.into(),
            state: "job_running".into(),
            version: version(&req.app.dir),
            running: !req.app.files_only && req.app.service.running,
            events: vec![],
        }
    }

    // Keep a bounded event journal and its status in the same atomic snapshot:
    // a reader can never see a successful result without its recovery events.
    fn persist(&self) -> Result<()> {
        let dir = self.path();
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer(&mut file, self)?;
        file.as_file().sync_all()?;
        #[cfg(unix)]
        {
            file.persist(dir.join(STATUS))?;
            File::open(dir)?.sync_all()?;
        }
        #[cfg(windows)]
        {
            // MoveFileEx can report a sharing violation or access denied
            // while a reader still has the previous snapshot open.
            let mut retries = 0;
            loop {
                match file.persist(dir.join(STATUS)) {
                    Ok(_) => break,
                    Err(e) if retries < 6 && matches!(e.error.raw_os_error(), Some(5 | 32)) => {
                        file = e.file;
                        retries += 1;
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }
}

fn version(dir: &Path) -> String {
    read_record(dir)
        .ok()
        .flatten()
        .map(|r| r.version)
        .filter(|v| semver::Version::parse(v).is_ok())
        .unwrap_or_default()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(target_os = "macos")]
pub fn lock_root() -> Result<PathBuf> {
    // /private/var/run is writable by the daemon group on macOS.
    ipc::prepare()?;
    Ok(ipc::root().parent().unwrap().to_owned())
}

fn directory(id: &str) -> Result<PathBuf> {
    ensure!(valid_id(id), t!("dir_error"));
    let path = ipc::root().join(id);
    ipc::check(&path)?;
    Ok(path)
}

pub fn read(id: &str) -> Result<Run> {
    read_run(id, &directory(id)?)
}

fn read_run(id: &str, dir: &Path) -> Result<Run> {
    let load = || -> Result<Run> {
        let run: Run = serde_json::from_slice(&fs::read(dir.join(STATUS))?)?;
        ensure!(run.id == id, t!("bad_record"));
        Ok(run)
    };
    let mut run = load()?;
    if run.active() {
        let lease = File::options()
            .read(true)
            .write(true)
            .open(dir.join(LEASE))?;
        match lease.try_lock() {
            Ok(()) => {
                // The executor may have published its terminal record between
                // our first read and acquiring its lease.
                run = load()?;
                if run.active() {
                    run.state = "job_unknown".into();
                }
            }
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(run)
}

pub fn history() -> Result<Vec<Run>> {
    let root = ipc::root();
    if !root.try_exists()? {
        return Ok(vec![]);
    }
    ipc::check(&root)?;
    let mut runs = Vec::new();
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let name = entry.file_name();
        let id = name.to_string_lossy();
        if valid_id(&id) && entry.file_type()?.is_dir() && entry.path().join(STATUS).try_exists()? {
            match read(&id) {
                Ok(run) => runs.push(run),
                Err(e) if entry.path().exists() => return Err(e),
                Err(_) => {}
            }
        }
    }
    runs.sort_by_key(|r| std::cmp::Reverse(r.started));
    Ok(runs)
}

fn prune() {
    if let Ok(runs) = history() {
        for (index, run) in runs
            .iter()
            .filter(|r| {
                !matches!(
                    r.state.as_str(),
                    "job_running" | "job_unknown" | "job_recovery"
                )
            })
            .enumerate()
        {
            let _ = fs::remove_file(run.path().join(platform::INSTALLER));
            if index >= 20 {
                let _ = fs::remove_dir_all(run.path());
            }
        }
    }
}

pub fn submit(
    app: Installation,
    plan: Plan,
    package: Option<Package>,
    uninstall: Option<bool>,
) -> Result<String> {
    let id = Uuid::new_v4().simple().to_string();
    let request = Request {
        id: id.clone(),
        app,
        plan,
        package,
        uninstall,
        home: home(),
    };
    let bytes = serde_json::to_vec(&request)?;
    ipc::prepare()?;
    let dir = ipc::root().join(&id);
    fs::create_dir(&dir)?;
    #[cfg(unix)]
    platform::private(&dir)?;
    ipc::check(&dir)?;
    let result = send(&id, &dir, &bytes);
    if result.is_err() && !dir.join(STATUS).exists() {
        #[cfg(windows)]
        ipc::cleanup(&dir);
        let _ = fs::remove_dir_all(&dir);
    }
    result.map(|()| id)
}

fn send(id: &str, dir: &Path, bytes: &[u8]) -> Result<()> {
    let worker = dir.join(platform::INSTALLER);
    #[cfg(target_os = "linux")]
    let exe = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = std::env::current_exe()?;
    fs::copy(exe, &worker)?;
    let mut command = Command::new(worker);
    command
        .args([INTERNAL, id])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut stream = ipc::launch(dir, command)?;
    // The worker holds its lease before connecting. On a lost reply, check
    // that same lease and ID. Never assume that a broken pipe implies abort.
    let sent = stream
        .write_all(&(bytes.len() as u64).to_le_bytes())
        .and_then(|()| stream.write_all(bytes));
    if sent.is_ok() {
        let mut ack = [0];
        if stream.read_exact(&mut ack).is_ok() {
            match ack[0] {
                1 => return Ok(()),
                2 => bail!(t!("locked")),
                3 => bail!(t!("changed")),
                _ => bail!(t!("job_rejected")),
            }
        }
    }
    drop(stream);
    File::options()
        .read(true)
        .write(true)
        .open(dir.join(LEASE))?
        .lock()?;
    ensure!(dir.join(STATUS).try_exists()?, t!("job_rejected"));
    Ok(())
}

pub fn entry() -> Option<bool> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some(INTERNAL) {
        return None;
    }
    Some(elevate::is_elevated() && args.next().is_some_and(|id| worker(&id).is_ok()))
}

fn worker(id: &str) -> Result<()> {
    let _signals = IgnoreInterrupts::new();
    let dir = directory(id)?;
    let lease = File::create_new(dir.join(LEASE))?;
    lease.try_lock()?;
    let mut stream = ipc::connect(&dir)?;
    let mut size = [0; 8];
    stream.read_exact(&mut size)?;
    let size = u64::from_le_bytes(size);
    let mut data = vec![];
    Read::by_ref(&mut stream)
        .take(size)
        .read_to_end(&mut data)?;
    ensure!(data.len() as u64 == size, t!("job_rejected"));
    let req: Request = serde_json::from_slice(&data)?;
    ensure!(req.id == id, t!("job_rejected"));
    let app = &req.app;
    let mut rejection = 0;
    let accepted = (|| -> Result<_> {
        platform::check_dir(&app.dir)?;
        ensure!(
            app.files_only || service::init() != "-",
            t!("unsupported_init")
        );
        ensure!(
            !app.files_only || !app.service.registered || !app.service.belongs(&app.dir),
            t!("conflict")
        );
        ensure!(app.takeover || !app.conflict(), t!("changed"));
        ensure!(
            req.uninstall.is_some() || req.package.is_some() || app.record.is_some(),
            t!("bad_record")
        );
        rejection = 2;
        let lock = platform::lock(&app.dir)?;
        let service = (!app.files_only)
            .then(|| platform::service_lock(&app.service.name))
            .transpose()?;
        rejection = 3;
        app.verify()?;
        rejection = 0;
        let run = Run::new(&req);
        run.persist()?;
        RECORDER.with(|cell| {
            cell.replace(Some(Recorder {
                run,
                home: req.home.clone(),
                last: Instant::now(),
                committed: false,
                restored: None,
                log_error: false,
            }))
        });
        Ok((lock, service))
    })();
    let _ = stream.write_all(&[if accepted.is_ok() { 1 } else { rejection }]);
    drop(stream);
    let _locks = accepted?;
    let result = match req.uninstall {
        Some(purge) => app.uninstall(purge).map(|()| {
            let _ = fs::remove_dir(&app.dir);
        }),
        None => app.apply(&req.plan, req.package.as_ref(), true),
    };
    record(|r| r.finish(app, result.is_ok()));
    prune();
    #[cfg(unix)]
    let _ = fs::remove_file(dir.join(platform::INSTALLER));
    #[cfg(windows)]
    ipc::cleanup(&dir);
    result
}

// Scripted invocations use exactly the same backend but have no recorder.
// Never pass arbitrary exception text, command output, URLs or TOML here.
thread_local! {
    static RECORDER:RefCell<Option<Recorder>>=const {RefCell::new(None)};
}

struct Recorder {
    run: Run,
    home: Option<PathBuf>,
    last: Instant,
    committed: bool,
    restored: Option<bool>,
    log_error: bool,
}

impl Recorder {
    fn append(&mut self, key: &str, detail: String) {
        let events = &mut self.run.events;
        if events.len() == MAX_EVENTS {
            let oldest = events
                .iter()
                .position(|e| !e.failed && e.key != "job_backup")
                .unwrap_or(0);
            events.remove(oldest);
        }
        events.push(Event {
            sequence: events.last().map_or(1, |e| e.sequence + 1),
            at: now(),
            key: key.into(),
            detail,
            done: 0,
            total: 0,
            retry: 0,
            failed: false,
        });
    }
    fn flush(&mut self) {
        self.log_error |= self.run.persist().is_err();
        self.last = Instant::now();
    }
    fn failed(&mut self) {
        if let Some(last) = self.run.events.last_mut() {
            last.failed = true;
        }
    }
    fn finish(&mut self, app: &Installation, ok: bool) {
        if !ok && self.restored.is_none() && !self.committed {
            self.failed();
        }
        self.run.version = version(&app.dir);
        if !app.files_only {
            self.run.running =
                Service::probe(&self.run.service).is_ok_and(|s| s.running && s.belongs(&app.dir));
        }
        let state = match self.restored {
            Some(true) => "job_rollback",
            Some(false) => "job_recovery",
            None if !ok && !self.committed => "job_failed",
            None if !ok || self.log_error => "job_warning",
            None => "job_success",
        };
        if self.log_error {
            self.append("job_log_error", String::new());
        }
        self.run.state = state.into();
        self.append(state, String::new());
        self.flush();
    }
}

pub fn home() -> Option<PathBuf> {
    RECORDER
        .with(|cell| cell.borrow().as_ref().and_then(|r| r.home.clone()))
        .or_else(|| {
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
        })
}

fn record(f: impl FnOnce(&mut Recorder)) {
    RECORDER.with(|cell| {
        if let Some(recorder) = cell.borrow_mut().as_mut() {
            f(recorder);
        }
    });
}

pub fn note(key: &'static str, path: &Path) {
    record(|r| {
        let detail = path
            .to_string_lossy()
            .chars()
            .filter(|c| !c.is_control())
            .take(4096)
            .collect();
        r.append(key, detail);
        r.flush();
    });
}
pub fn step(key: &'static str) {
    note(key, Path::new(""))
}
pub fn checking(file: &str, done: u64, total: u64) {
    record(|r| {
        if let Some(event) = r.run.events.last_mut() {
            event.detail = file.chars().filter(|c| !c.is_control()).collect();
            event.done = done;
            event.total = total;
        }
    });
}
pub fn progress(done: u64, total: u64, retry: u64) {
    record(|r| {
        let Some(event) = r.run.events.last_mut() else {
            return;
        };
        let sample = event.key == "job_observe";
        if sample && event.done > 0 {
            r.append("job_observe", String::new());
        }
        if let Some(event) = r.run.events.last_mut() {
            event.done = done;
            event.total = total;
            event.retry = retry;
        }
        if sample || done == total || r.last.elapsed() >= Duration::from_millis(150) {
            r.flush();
        }
    });
}
pub fn committed() {
    record(|r| r.committed = true);
}
pub fn restore() {
    record(|r| r.failed());
    step("job_restore");
}
pub fn restored(ok: bool, stage: &Path) {
    record(|r| {
        r.restored = Some(ok);
        if !ok {
            r.failed();
        }
    });
    if !ok {
        note("job_recovery", stage);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_run_is_unknown_until_a_terminal_result_exists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let owner = File::create_new(root.join(LEASE)).unwrap();
        owner.try_lock().unwrap();
        let id = Uuid::new_v4().simple().to_string();
        let mut run = Run {
            id: id.clone(),
            dir: root.into(),
            service: service::DEFAULT.into(),
            started: now(),
            action: "update".into(),
            state: "job_running".into(),
            version: "2.7.1".into(),
            running: true,
            events: vec![],
        };
        let save =
            |run: &Run| fs::write(root.join(STATUS), serde_json::to_vec(run).unwrap()).unwrap();
        save(&run);
        assert!(read_run(&id, root).unwrap().active());
        drop(owner);
        assert_eq!(read_run(&id, root).unwrap().state, "job_unknown");
        run.state = "job_rollback".into();
        save(&run);
        assert_eq!(read_run(&id, root).unwrap().state, "job_rollback");
    }
}
