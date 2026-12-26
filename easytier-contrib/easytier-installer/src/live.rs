//! Read-only snapshots. A monitor belongs to one immutable installation baseline.
//! The native service, listening process and network UUID must all agree.
use crate::{install::Installation, platform, service::Service};
use serde::Deserialize;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub struct Sample {
    pub ip: String,
    pub peers: Option<usize>,
    pub version: String,
    pub at: Instant,
    pub stale: bool,
}

struct Row {
    id: Uuid,
    sample: Option<Sample>,
    due: Instant,
    interval: u64,
}

struct Probe {
    service: Service,
    pid: Option<u32>,
    port: Option<u16>,
}

pub struct Monitor {
    pub service: Service,
    pub pid: Option<u32>,
    known: bool,
    port: Option<u16>,
    due: Instant,
    probe: Option<JoinHandle<Option<Probe>>>,
    rows: HashMap<String, Row>,
    queries: Vec<(String, JoinHandle<Option<Sample>>)>,
    cancelled: Arc<AtomicBool>,
}

impl Monitor {
    pub fn new(app: &Installation) -> Self {
        let now = Instant::now();
        let mut rows = HashMap::new();
        let mut ids = HashSet::new();
        let mut duplicates = HashSet::new();
        for net in &app.old.nets {
            let Some(id) = net.instance_id().and_then(|s| Uuid::parse_str(s).ok()) else {
                continue;
            };
            if !ids.insert(id) {
                duplicates.insert(id);
            }
            if net.enabled {
                rows.insert(
                    net.file.clone(),
                    Row {
                        id,
                        sample: None,
                        due: now,
                        interval: 5,
                    },
                );
            }
        }
        rows.retain(|_, r| !duplicates.contains(&r.id));
        Self {
            service: app.service.clone(),
            pid: None,
            known: true,
            port: None,
            due: now,
            probe: None,
            rows,
            queries: Vec::new(),
            cancelled: Arc::default(),
        }
    }

    pub fn known(&self) -> bool {
        self.known
    }

    pub fn sample(&self, file: &str) -> Option<&Sample> {
        self.rows.get(file)?.sample.as_ref()
    }

    pub fn refresh(&mut self) {
        self.due = Instant::now();
        for row in self.rows.values_mut() {
            row.due = self.due;
            row.interval = 5;
        }
    }

    pub fn pause(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.probe = None;
        self.queries.clear();
        self.port = None;
        self.cancelled = Arc::default();
        for row in self.rows.values_mut() {
            if let Some(sample) = &mut row.sample {
                sample.stale = true;
            }
        }
        self.refresh();
    }

    pub fn tick(&mut self, app: &Installation, visible: &[usize]) {
        if app.files_only {
            return;
        }
        let now = Instant::now();
        if self.probe.as_ref().is_some_and(JoinHandle::is_finished) {
            let result = self.probe.take().unwrap().join().ok().flatten();
            let pid = result.as_ref().and_then(|p| p.pid);
            let port = result.as_ref().and_then(|p| p.port);
            if self.pid != pid || self.port != port {
                self.pause();
            }
            self.pid = pid;
            self.port = port;
            self.known = result.is_some();
            if let Some(probe) = result {
                self.service = probe.service;
            }
            self.due = now + Duration::from_secs(3);
        }
        if self.probe.is_none() && now >= self.due {
            let dir = app.dir.clone();
            let name = self.service.name.clone();
            let managed = app.record.is_some();
            self.probe = Some(worker(&self.cancelled, move || {
                let service = Service::probe(&name).ok()?;
                let pid = service
                    .running
                    .then(|| service_pid(&name))
                    .flatten()
                    .filter(|p| *p != 0);
                let port = pid
                    .filter(|_| managed && service.manages(&dir))
                    .and_then(rpc_port);
                Some(Probe { service, pid, port })
            }));
        }

        for (file, task) in self.queries.extract_if(.., |(_, task)| task.is_finished()) {
            let row = self.rows.get_mut(&file).unwrap();
            // The worker only returns a sample for a verified instance.
            if let Some(sample) = task.join().ok().flatten() {
                row.sample = Some(sample);
                row.interval = 5;
            } else {
                if let Some(sample) = &mut row.sample {
                    sample.stale = true;
                }
                row.interval = (row.interval * 2).min(60);
            }
            row.due = now + Duration::from_secs(row.interval);
        }
        let (Some(pid), Some(port)) = (self.pid, self.port) else {
            return;
        };
        for row in self.rows.values_mut() {
            if let Some(sample) = &mut row.sample {
                sample.stale |= sample.at.elapsed() > Duration::from_secs(10);
            }
        }
        for index in visible {
            if self.queries.len() == 2 {
                break;
            }
            let Some(net) = app.old.nets.get(*index) else {
                continue;
            };
            let Some(row) = self.rows.get(&net.file) else {
                continue;
            };
            if now >= row.due && !self.queries.iter().any(|(file, _)| file == &net.file) {
                let cli = app.dir.join(platform::CLI);
                let id = row.id;
                let task = worker(&self.cancelled, move || query(&cli, pid, port, id));
                self.queries.push((net.file.clone(), task));
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

// Restrict timeouts to read-only probes. A service operation during apply or
// rollback must never be killed just because a TUI has stopped watching.
thread_local! {
    static CANCELLED: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

fn worker<T: Send + 'static>(
    cancelled: &Arc<AtomicBool>,
    run: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    let cancelled = cancelled.clone();
    thread::spawn(move || {
        CANCELLED.set(Some(cancelled));
        run()
    })
}

pub fn sampling() -> bool {
    CANCELLED.with_borrow(Option::is_some)
}

fn cancelled() -> bool {
    CANCELLED.with_borrow(|flag| flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)))
}

pub fn output(cmd: &mut Command) -> Option<String> {
    if cancelled() {
        return None;
    }
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    // Drain concurrently so a long peer table cannot block the CLI on a full pipe.
    let reader = thread::spawn(move || {
        let mut data = String::new();
        stdout.take(LIMIT + 1).read_to_string(&mut data).ok()?;
        data.truncate(data.trim_end().len());
        (data.len() <= LIMIT as usize).then_some(data)
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                while status.success()
                    && !reader.is_finished()
                    && !cancelled()
                    && Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(5));
                }
                return (status.success() && reader.is_finished())
                    .then(|| reader.join().ok().flatten())
                    .flatten();
            }
            Ok(None) if !cancelled() && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

// Never retain NodeInfo.config, which can include secrets.
#[derive(Deserialize)]
struct Node {
    inst_id: String,
    peer_id: u32,
    #[serde(default)]
    ipv4_addr: String,
    version: String,
}

fn node(json: &str, id: Uuid) -> Option<Node> {
    let node: Node = serde_json::from_str(json).ok()?;
    if Uuid::parse_str(&node.inst_id).ok()? != id
        || (!node.ipv4_addr.is_empty()
            && node.ipv4_addr.parse::<ipnet::Ipv4Net>().is_err()
            && node.ipv4_addr.parse::<std::net::Ipv4Addr>().is_err())
    {
        return None;
    }
    Some(node)
}

fn peer_count(json: &str, local: u32) -> Option<usize> {
    #[derive(Deserialize)]
    struct Peer {
        id: String,
        cost: String,
    }
    let mut verified = false;
    let mut peers = HashSet::new();
    for peer in serde_json::from_str::<Vec<Peer>>(json).ok()? {
        let id = peer.id.parse::<u32>().ok()?;
        if peer.cost == "Local" {
            if id != local {
                return None;
            }
            verified = true;
        } else if id != local {
            peers.insert(id);
        }
    }
    verified.then_some(peers.len())
}

fn query(cli: &Path, pid: u32, port: u16, id: Uuid) -> Option<Sample> {
    if !platform::trusted(cli) || cli.is_symlink() {
        return None;
    }
    let address = format!("127.0.0.1:{port}");
    let instance = id.to_string();
    let run = |verb| {
        output(Command::new(cli).args(["-p", &address, "-i", &instance, "-o", "json", verb]))
    };
    let node = node(&run("node")?, id)?;
    let peers = run("peer").and_then(|json| peer_count(&json, node.peer_id));
    // Catch an intervening restart or a daemon taking over the old port.
    (rpc_port(pid) == Some(port)).then(|| Sample {
        ip: node.ipv4_addr,
        version: node.version,
        peers,
        at: Instant::now(),
        stale: false,
    })
}

#[cfg(windows)]
fn service_pid(name: &str) -> Option<u32> {
    let status = crate::service::windows_state(name).ok()?;
    (status.dwCurrentState == windows_sys::Win32::System::Services::SERVICE_RUNNING)
        .then_some(status.dwProcessId)
}

#[cfg(unix)]
fn service_pid(name: &str) -> Option<u32> {
    match crate::service::init() {
        "systemd" => output(Command::new("systemctl").args([
            "show",
            &format!("{name}.service"),
            "--property=MainPID",
            "--value",
        ]))?
        .parse()
        .ok(),
        "OpenRC" => std::fs::read_to_string(format!("/run/{name}.pid"))
            .ok()?
            .trim()
            .parse()
            .ok(),
        "rc.d" => std::fs::read_to_string(format!("/var/run/{}.pid", name.replace('-', "_")))
            .ok()?
            .trim()
            .parse()
            .ok(),
        "launchd" => output(Command::new("launchctl").args(["print", &format!("system/{name}")]))?
            .lines()
            .find_map(|s| s.trim().strip_prefix("pid = ")?.parse().ok()),
        _ => None,
    }
}

// The daemon allocates ports from a half-open range. Never guess between
// multiple listeners (e.g. a manually configured network listening there).
fn unique_port(ports: impl Iterator<Item = u16>) -> Option<u16> {
    let mut candidates = ports.filter(|port| (15888..15900).contains(port));
    let port = candidates.next()?;
    candidates.next().is_none().then_some(port)
}

#[cfg(target_os = "linux")]
fn rpc_port(pid: u32) -> Option<u16> {
    use std::fs;
    let sockets: HashSet<_> = fs::read_dir(format!("/proc/{pid}/fd"))
        .ok()?
        .flatten()
        .filter_map(|fd| fs::read_link(fd.path()).ok())
        .collect();
    let tcp = fs::read_to_string("/proc/net/tcp").ok()?;
    linux_port(&tcp, &sockets)
}

#[cfg(target_os = "linux")]
fn linux_port(tcp: &str, sockets: &HashSet<std::path::PathBuf>) -> Option<u16> {
    unique_port(tcp.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let (ip, port) = fields.nth(1)?.split_once(':')?;
        if !matches!(ip, "00000000" | "0100007F") || fields.nth(1)? != "0A" {
            return None;
        }
        let inode = fields.nth(5)?;
        if !sockets.contains(Path::new(&format!("socket:[{inode}]"))) {
            return None;
        }
        u16::from_str_radix(port, 16).ok()
    }))
}

#[cfg(target_os = "macos")]
fn rpc_port(pid: u32) -> Option<u16> {
    let sockets = output(Command::new("/usr/sbin/lsof").args([
        "-nP",
        "-a",
        "-p",
        &pid.to_string(),
        "-i4TCP",
        "-sTCP:LISTEN",
        "-Fn",
    ]))?;
    unique_port(sockets.lines().filter_map(|line| {
        let (ip, port) = line.strip_prefix('n')?.rsplit_once(':')?;
        if !matches!(ip, "*" | "127.0.0.1") {
            return None;
        }
        port.parse().ok()
    }))
}

#[cfg(target_os = "freebsd")]
fn rpc_port(pid: u32) -> Option<u16> {
    let sockets = output(Command::new("sockstat").args(["-4l", "-P", "tcp"]))?;
    unique_port(sockets.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.nth(2)?.parse::<u32>().ok()? != pid {
            return None;
        }
        let (ip, port) = fields.nth(2)?.rsplit_once(':')?;
        if !matches!(ip, "*" | "127.0.0.1") {
            return None;
        }
        port.parse().ok()
    }))
}

#[cfg(windows)]
fn rpc_port(pid: u32) -> Option<u16> {
    use windows_sys::Win32::{
        Foundation::ERROR_INSUFFICIENT_BUFFER, NetworkManagement::IpHelper::*,
    };
    let mut size = 0;
    let mut table = Vec::<u32>::new();
    // SAFETY: the API first reports the required length in bytes. The table
    // contains one DWORD count followed by DWORD-aligned, fixed-size IPv4 rows.
    unsafe {
        if GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            2,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
        {
            return None;
        }
        table.resize((size as usize).div_ceil(4), 0);
        if GetExtendedTcpTable(
            table.as_mut_ptr().cast(),
            &mut size,
            0,
            2,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != 0
        {
            return None;
        }
        let (count, rows) = table.split_first()?;
        if *count as usize > size_of_val(rows) / size_of::<MIB_TCPROW_OWNER_PID>() {
            return None;
        }
        let rows = std::slice::from_raw_parts(
            rows.as_ptr().cast::<MIB_TCPROW_OWNER_PID>(),
            *count as usize,
        );
        unique_port(
            rows.iter()
                .filter(|row| row.dwOwningPid == pid && matches!(row.dwLocalAddr, 0 | 0x0100007f))
                .map(|row| u16::from_be(row.dwLocalPort as u16)),
        )
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn rpc_port(_: u32) -> Option<u16> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_identity_is_required_even_without_a_lease() {
        let id = Uuid::new_v4();
        let json =
            format!(r#"{{"inst_id":"{id}","peer_id":91,"version":"2.7.2","config":"private"}}"#);
        assert!(node(&json, id).unwrap().ipv4_addr.is_empty());
        assert!(node(&json, Uuid::new_v4()).is_none());
        assert!(
            node(
                r#"{"peer_id":91,"ipv4_addr":"10.0.1.2/24","version":"2.7.2"}"#,
                id
            )
            .is_none()
        );
    }

    #[test]
    fn peers_need_a_matching_local_row_and_include_relay_routes_once() {
        let json = r#"[
          {"id":"4","cost":"Local"},
          {"id":"4","cost":"1"},
          {"id":"7","cost":"2"},
          {"id":"7","cost":"3"},
          {"id":"8","cost":"1"}
        ]"#;
        assert_eq!(peer_count(json, 4), Some(2));
        assert_eq!(peer_count(json, 7), None);
        assert_eq!(peer_count(r#"[{"id":"4","cost":"Local"}]"#, 4), Some(0));
        assert_eq!(peer_count(r#"[{"id":"4","cost":"1"}]"#, 4), None);
        assert_eq!(peer_count("[]", 4), None);
    }

    #[test]
    fn do_not_guess_between_rpc_listeners() {
        assert_eq!(unique_port([15887, 15888, 15900].into_iter()), Some(15888));
        assert_eq!(unique_port([15888, 15899].into_iter()), None);
        assert_eq!(unique_port([15900].into_iter()), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ignores_other_daemons_and_established_connections() {
        let tcp = "0: 00000000:3E10 00000000:0000 0A 0:0 00:0 0 0 0 308
                   1: 00000000:3E11 00000000:0000 0A 0:0 00:0 0 0 0 604
                   2: 0100007F:3E12 0100007F:A0B1 01 0:0 00:0 0 0 0 904";
        assert_eq!(
            linux_port(
                tcp,
                &HashSet::from(["socket:[604]".into(), "socket:[904]".into()])
            ),
            Some(15889)
        );
    }
}
