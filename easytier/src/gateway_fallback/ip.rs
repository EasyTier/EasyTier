use super::policy::{self, Selection};
use crate::common::netns::NetNS;
use anyhow::{Context, ensure};
use easytier_core::socket::SocketContext;
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::{
    io::Read,
    net::Ipv4Addr,
    os::fd::AsRawFd,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Route = 0,
    Rule = 1,
}
impl Kind {
    pub fn field(self) -> &'static str {
        match self {
            Self::Route => "routes",
            Self::Rule => "rules",
        }
    }
}

pub(super) struct Plan {
    pub target: Ipv4Addr,
    pub selection: Selection,
    pub mark: u32,
    pub priority: u32,
    pub namespace: Value,
}
fn number(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| n.try_into().ok()).or_else(|| {
        let s = v.as_str()?;
        if let Some(s) = s.strip_prefix("0x") {
            u32::from_str_radix(s, 16).ok()
        } else {
            s.parse().ok()
        }
    })
}
impl Plan {
    pub fn matches(&self, kind: Kind, value: &Value) -> bool {
        let Some(object) = value.as_object() else {
            return false;
        };
        match kind {
            Kind::Route => {
                object.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "dst"
                            | "gateway"
                            | "dev"
                            | "table"
                            | "protocol"
                            | "prefsrc"
                            | "flags"
                            | "metric"
                            | "scope"
                            | "type"
                    )
                }) && policy::host_route(value, self.target)
                    && policy::route_table(value) == Some(self.mark)
                    && value["gateway"] == self.selection.gateway.to_string()
                    && value["dev"] == self.selection.device
                    && value["prefsrc"] == self.selection.source.to_string()
                    && number(&value["protocol"]) == Some(242)
                    && number(&value["metric"]) == Some(self.mark)
                    && value["flags"] == json!(["onlink"])
                    && value.get("scope").is_none_or(|v| v == "global" || v == "0")
                    && value.get("type").is_none_or(|v| v == "unicast" || v == "1")
            }
            Kind::Rule => {
                object.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "priority"
                            | "src"
                            | "dst"
                            | "table"
                            | "protocol"
                            | "fwmark"
                            | "fwmask"
                            | "action"
                    )
                }) && number(&value["priority"]) == Some(self.priority)
                    && value["src"] == "all"
                    && policy::host_route(value, self.target)
                    && policy::table(&value["table"]) == Some(self.mark)
                    && number(&value["protocol"]) == Some(242)
                    && number(&value["fwmark"]) == Some(self.mark)
                    && value
                        .get("fwmask")
                        .is_none_or(|v| number(v) == Some(u32::MAX))
                    && value.get("action").is_none_or(|v| v == "to_tbl")
            }
        }
    }
    pub fn args(&self, kind: Kind, add: bool) -> Vec<String> {
        let verb = if add { "add" } else { "del" };
        let target = format!("{}/32", self.target);
        let mark = self.mark.to_string();
        let priority = self.priority.to_string();
        let gateway = self.selection.gateway.to_string();
        let source = self.selection.source.to_string();
        let fwmark = format!("{mark}/0xffffffff");
        match kind {
            Kind::Route => vec![
                "route",
                verb,
                &target,
                "via",
                &gateway,
                "dev",
                &self.selection.device,
                "src",
                &source,
                "onlink",
                "table",
                &mark,
                "proto",
                "242",
                "metric",
                &mark,
            ],
            Kind::Rule => vec![
                "rule", verb, "priority", &priority, "from", "all", "to", &target, "fwmark",
                &fwmark, "lookup", &mark, "protocol", "242",
            ],
        }
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    pub fn unused(mark: u32, priority: u32, snapshot: &Value) -> bool {
        (0x40000000..=0x7fffffff).contains(&mark)
            && snapshot["routes"]
                .as_array()
                .is_some_and(|a| a.iter().all(|r| policy::route_table(r) != Some(mark)))
            && snapshot["rules"].as_array().is_some_and(|a| {
                a.iter().all(|r| {
                    policy::table(&r["table"]) != Some(mark)
                        && number(&r["fwmark"]) != Some(mark)
                        && number(&r["priority"]) != Some(priority)
                })
            })
    }
}

pub(super) trait Kernel: Send + 'static {
    fn enter_worker(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn snapshot(&self, context: &SocketContext) -> anyhow::Result<Value>;
    fn change(
        &self,
        context: &SocketContext,
        plan: &Plan,
        kind: Kind,
        add: bool,
    ) -> anyhow::Result<()>;
}
pub(super) struct IpKernel {
    ip: PathBuf,
    #[cfg(target_os = "linux")]
    base: std::fs::File,
}
impl IpKernel {
    pub fn new() -> anyhow::Result<Self> {
        let ip = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .context("iproute2 is unavailable")?;
        Ok(Self {
            ip,
            #[cfg(target_os = "linux")]
            base: std::fs::File::open("/proc/self/ns/net")?,
        })
    }
    fn command(&self, args: &[String]) -> anyhow::Result<Vec<u8>> {
        let mut child = Command::new(&self.ip)
            .args(["-4", "-j", "-N", "-details"])
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let until = Instant::now() + Duration::from_millis(200);
        let result = (|| {
            let mut stdout = child.stdout.take().context("missing iproute2 output")?;
            let fd = stdout.as_raw_fd();
            // SAFETY: stdout owns this live pipe descriptor for the entire drain.
            let flags = unsafe { nix::libc::fcntl(fd, nix::libc::F_GETFL) };
            if flags < 0
                || unsafe {
                    nix::libc::fcntl(fd, nix::libc::F_SETFL, flags | nix::libc::O_NONBLOCK)
                } < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            let (mut output, mut eof, mut status) = (Vec::new(), false, None);
            let mut buffer = [0_u8; 16384];
            loop {
                ensure!(Instant::now() < until, "iproute2 command timed out");
                let mut progressed = false;
                if !eof {
                    match stdout.read(&mut buffer) {
                        Ok(0) => eof = true,
                        Ok(n) => {
                            ensure!(
                                output.len() + n <= 1024 * 1024,
                                "iproute2 snapshot is too large"
                            );
                            output.extend_from_slice(&buffer[..n]);
                            progressed = true;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
                if status.is_none() {
                    status = child.try_wait()?;
                }
                if let Some(status) = status {
                    ensure!(status.success(), "iproute2 command failed");
                    if eof {
                        ensure!(Instant::now() < until, "iproute2 command timed out");
                        return Ok(output);
                    }
                }
                if !progressed {
                    std::thread::sleep(
                        Duration::from_millis(2)
                            .min(until.saturating_duration_since(Instant::now())),
                    );
                }
            }
        })();
        if result.is_err() {
            // No partial output escapes any error. Always kill and reap even if
            // setup, draining, the cap or the deadline failed before child exit.
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
    fn run<T>(
        &self,
        context: &SocketContext,
        f: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.enter_worker()?;
        // NetNS uses thread-local guards; no await is allowed inside this closure.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            NetNS::from_socket_context(context).run(f)
        }))
        .map_err(|_| anyhow::anyhow!("cannot enter fallback network namespace"))?
    }
}
#[cfg(target_os = "linux")]
fn namespace() -> anyhow::Result<Value> {
    let m = std::fs::metadata("/proc/thread-self/ns/net")?;
    Ok(json!([m.dev(), m.ino()]))
}
#[cfg(not(target_os = "linux"))]
fn namespace() -> anyhow::Result<Value> {
    anyhow::bail!("Linux network namespaces are unavailable")
}
impl Kernel for IpKernel {
    fn enter_worker(&self) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let current = std::fs::metadata("/proc/thread-self/ns/net")?;
            let base = self.base.metadata()?;
            if (current.dev(), current.ino()) != (base.dev(), base.ino()) {
                nix::sched::setns(&self.base, nix::sched::CloneFlags::CLONE_NEWNET)?;
            }
        }
        Ok(())
    }
    fn snapshot(&self, context: &SocketContext) -> anyhow::Result<Value> {
        self.run(context, || {
            let mut result = json!({"namespace": namespace()?});
            for (field, args) in [
                ("links", vec!["link", "show"]),
                ("addresses", vec!["address", "show"]),
                ("routes", vec!["route", "show", "table", "all"]),
                ("rules", vec!["rule", "show"]),
            ] {
                let value: Value = serde_json::from_slice(
                    &self.command(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())?,
                )?;
                ensure!(
                    value.as_array().is_some_and(|v| v.len() <= 16384),
                    "invalid iproute2 snapshot"
                );
                result[field] = value;
            }
            Ok(result)
        })
    }
    fn change(
        &self,
        context: &SocketContext,
        plan: &Plan,
        kind: Kind,
        add: bool,
    ) -> anyhow::Result<()> {
        self.run(context, || {
            ensure!(namespace()? == plan.namespace, "fallback namespace changed");
            self.command(&plan.args(kind, add))?;
            Ok(())
        })
    }
}

#[cfg(test)]
#[path = "command_tests.rs"]
mod command_tests;
