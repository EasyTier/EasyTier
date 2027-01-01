//! Root-only integration fixture: every address, route and policy mutation is
//! inside freshly owned network namespaces. Not a native Windows test.
use super::*;
use crate::common::netns::NetNS;
use easytier_core::socket::NetNamespace;
use serde_json::Value;
use std::{
    io::{BufRead, Read, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

const SOURCE: &str = "192.168.50.2";
const TARGET: &str = "192.168.50.150";
struct Fixture {
    names: Vec<String>,
    ip: String,
    server: Option<Child>,
}
impl Fixture {
    fn new() -> Self {
        assert_eq!(
            std::env::var("EASYTIER_RUN_GATEWAY_NETNS_TESTS").as_deref(),
            Ok("1"),
            "explicit namespace-test opt-in required"
        );
        let ip = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file())
            .unwrap()
            .to_owned();
        let mut f = Self {
            names: Vec::new(),
            ip,
            server: None,
        };
        let id = format!("et-gf-{}-{:x}", std::process::id(), rand::random::<u64>());
        for role in ["c", "r", "t"] {
            let name = format!("{id}-{role}");
            f.run(&["netns", "add", &name]);
            f.names.push(name);
        }
        f.run(&[
            "link",
            "add",
            "eth0",
            "netns",
            f.c(),
            "type",
            "veth",
            "peer",
            "name",
            "eth0",
            "netns",
            f.r(),
        ]);
        f.run(&[
            "link",
            "add",
            "eth1",
            "netns",
            f.r(),
            "type",
            "veth",
            "peer",
            "name",
            "eth0",
            "netns",
            f.t(),
        ]);
        for (ns, dev, cidr) in [
            (f.c(), "eth0", "192.168.50.2/24"),
            (f.r(), "eth0", "192.168.50.1/25"),
            (f.r(), "eth1", "192.168.50.129/25"),
            (f.t(), "eth0", "192.168.50.150/25"),
        ] {
            f.run(&["-n", ns, "address", "add", cidr, "dev", dev]);
            f.run(&["-n", ns, "link", "set", dev, "up"]);
            f.run(&["-n", ns, "link", "set", "lo", "up"]);
        }
        f.run(&[
            "-n",
            f.c(),
            "route",
            "add",
            "default",
            "via",
            "192.168.50.1",
        ]);
        f.run(&[
            "-n",
            f.t(),
            "route",
            "add",
            "default",
            "via",
            "192.168.50.129",
        ]);
        f.run(&[
            "netns",
            "exec",
            f.r(),
            "/usr/sbin/sysctl",
            "-q",
            "-w",
            "net.ipv4.ip_forward=1",
        ]);
        f
    }
    fn c(&self) -> &str {
        &self.names[0]
    }
    fn r(&self) -> &str {
        &self.names[1]
    }
    fn t(&self) -> &str {
        &self.names[2]
    }
    fn run(&self, args: &[&str]) -> Vec<u8> {
        let output = Command::new(&self.ip).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
    fn read(&self, args: &[&str]) -> Value {
        let mut all = vec!["-n", self.c(), "-4", "-j", "-N", "-details"];
        all.extend_from_slice(args);
        serde_json::from_slice(&self.run(&all)).unwrap()
    }
    fn context(&self) -> SocketContext {
        SocketContext {
            netns: Some(NetNamespace::new(self.c())),
            ..SocketContext::default()
        }
    }
    async fn lease(&self) -> GatewayRoute {
        acquire(TARGET.parse().unwrap(), self.context())
            .await
            .unwrap()
            .expect("eligible isolated Ethernet fixture was rejected")
    }
    fn start_server(&mut self) {
        let python = "import socket,select\nt=socket.socket();t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);t.bind(('192.168.50.150',40080));t.listen()\nu=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind(('192.168.50.150',40080))\nprint('READY',flush=True)\nwhile True:\n for s in select.select([t,u],[],[])[0]:\n  if s is u:\n   b,a=u.recvfrom(512);u.sendto(b,a)\n  else:\n   c,a=t.accept();c.settimeout(1);b=c.recv(512);c.sendall(b);c.close()";
        let mut child = Command::new(&self.ip)
            .args([
                "netns",
                "exec",
                self.t(),
                "/usr/bin/python3",
                "-u",
                "-c",
                python,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = child.stdout.take().unwrap();
        self.server = Some(child);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = std::io::BufReader::new(output)
                .read_line(&mut line)
                .map(|_| line);
            let _ = tx.send(result);
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
                .trim(),
            "READY"
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.server.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        for name in self.names.iter().rev() {
            let _ = Command::new(&self.ip).args(["netns", "del", name]).output();
        }
    }
}
fn exchange(context: &SocketContext, tcp: bool) -> std::io::Result<()> {
    NetNS::from_socket_context(context).run(|| {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            if tcp {
                socket2::Type::STREAM
            } else {
                socket2::Type::DGRAM
            },
            None,
        )?;
        socket.set_mark(context.socket_mark.unwrap_or(0))?;
        socket.bind(&std::net::SocketAddr::new(SOURCE.parse().unwrap(), 0).into())?;
        let destination = std::net::SocketAddr::new(TARGET.parse().unwrap(), 40080);
        let marker = b"native-lease-echo";
        let mut received = [0; 17];
        if tcp {
            socket.connect_timeout(&destination.into(), Duration::from_millis(300))?;
            let mut stream: std::net::TcpStream = socket.into();
            stream.set_read_timeout(Some(Duration::from_millis(500)))?;
            stream.set_write_timeout(Some(Duration::from_millis(500)))?;
            stream.write_all(marker)?;
            stream.read_exact(&mut received)?;
        } else {
            let socket: std::net::UdpSocket = socket.into();
            socket.set_read_timeout(Some(Duration::from_millis(300)))?;
            socket.connect(destination)?;
            socket.send(marker)?;
            let n = socket.recv(&mut received)?;
            assert_eq!(n, marker.len());
        }
        assert_eq!(&received, marker);
        Ok(())
    })
}
async fn eventually(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "namespace cleanup timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
#[ignore = "requires root, iproute2, python3 and explicit namespace-test opt-in"]
async fn native_mark_scopes_tcp_udp_and_independent_leases() {
    let mut f = Fixture::new();
    f.start_server();
    let main = f.read(&["route", "show", "table", "main"]);
    let rules = f.read(&["rule", "show"]);
    assert!(exchange(&f.context(), true).is_err());
    assert!(exchange(&f.context(), false).is_err());
    let a = f.lease().await;
    let b = f.lease().await;
    assert_ne!(a.context().socket_mark, b.context().socket_mark);
    assert!(exchange(&a.context(), true).is_ok());
    assert!(exchange(&a.context(), false).is_ok());
    assert!(
        exchange(&f.context(), true).is_err(),
        "unmarked traffic silently borrowed the fallback"
    );
    let mark = a.context().socket_mark.unwrap().to_string();
    assert_eq!(
        f.read(&["route", "get", TARGET, "from", SOURCE, "mark", &mark])[0]["gateway"],
        "192.168.50.1"
    );
    assert!(
        f.read(&["route", "get", TARGET, "from", SOURCE])[0]
            .get("gateway")
            .is_none()
    );
    drop(a);
    eventually(|| {
        f.read(&["rule", "show"]).as_array().unwrap().len() == rules.as_array().unwrap().len() + 1
    })
    .await;
    assert!(!b.invalidated().is_cancelled());
    assert!(exchange(&b.context(), true).is_ok());
    drop(b);
    eventually(|| f.read(&["rule", "show"]) == rules).await;
    eventually(|| {
        f.read(&["route", "show", "table", "all"])
            .as_array()
            .unwrap()
            .iter()
            .all(|r| super::policy::route_table(r).unwrap() < 0x40000000)
    })
    .await;
    assert_eq!(main, f.read(&["route", "show", "table", "main"]));
    eprintln!(
        "NATIVE_NETNS_PASS ordinary TCP+UDP failed; marked TCP+UDP echo passed; unmarked unchanged; independent leases and exact cleanup passed"
    );
}

#[tokio::test]
#[ignore = "requires root, iproute2 and explicit namespace-test opt-in"]
async fn native_external_replacement_is_retained() {
    let f = Fixture::new();
    let route = f.lease().await;
    let mark = route.context().socket_mark.unwrap().to_string();
    f.run(&[
        "-n",
        f.c(),
        "route",
        "replace",
        &format!("{TARGET}/32"),
        "via",
        "192.168.50.1",
        "dev",
        "eth0",
        "src",
        SOURCE,
        "onlink",
        "table",
        &mark,
        "proto",
        "99",
        "metric",
        &mark,
    ]);
    tokio::time::timeout(Duration::from_secs(2), route.invalidated().cancelled())
        .await
        .unwrap();
    eventually(|| f.read(&["rule", "show"]).as_array().unwrap().len() == 3).await;
    let replacement = f.read(&["route", "show", "table", &mark]);
    assert_eq!(replacement.as_array().unwrap().len(), 1);
    assert_eq!(replacement[0]["protocol"], "99");
    assert!(
        acquire(TARGET.parse().unwrap(), f.context())
            .await
            .unwrap()
            .is_none(),
        "foreign target /32 was borrowed"
    );
    assert_eq!(replacement, f.read(&["route", "show", "table", &mark]));
    eprintln!(
        "NATIVE_NETNS_PASS external private-table replacement retained; new acquisition rejected foreign /32"
    );
}

#[tokio::test]
#[ignore = "requires root, iproute2 and explicit namespace-test opt-in"]
async fn native_rejection_and_gateway_change_are_fail_closed() {
    let f = Fixture::new();
    let baseline = f.read(&["route", "show", "table", "all"]);
    for target in [
        SOURCE,
        "192.168.50.1",
        "192.168.50.0",
        "192.168.50.255",
        "8.8.8.8",
        "127.0.0.1",
    ] {
        assert!(
            acquire(target.parse().unwrap(), f.context())
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut marked = f.context();
    marked.socket_mark = Some(123);
    assert!(
        acquire(TARGET.parse().unwrap(), marked)
            .await
            .unwrap()
            .is_none()
    );
    f.run(&[
        "-n",
        f.c(),
        "rule",
        "add",
        "priority",
        "99",
        "lookup",
        "100",
    ]);
    assert!(
        acquire(TARGET.parse().unwrap(), f.context())
            .await
            .unwrap()
            .is_none()
    );
    f.run(&[
        "-n",
        f.c(),
        "rule",
        "del",
        "priority",
        "99",
        "lookup",
        "100",
    ]);
    f.run(&[
        "-n",
        f.c(),
        "route",
        "add",
        "default",
        "via",
        "192.168.50.3",
        "metric",
        "20",
    ]);
    assert!(
        acquire(TARGET.parse().unwrap(), f.context())
            .await
            .unwrap()
            .is_none()
    );
    f.run(&[
        "-n",
        f.c(),
        "route",
        "del",
        "default",
        "via",
        "192.168.50.3",
        "metric",
        "20",
    ]);
    assert_eq!(baseline, f.read(&["route", "show", "table", "all"]));
    let route = f.lease().await;
    f.run(&[
        "-n",
        f.c(),
        "route",
        "replace",
        "default",
        "via",
        "192.168.50.3",
    ]);
    tokio::time::timeout(Duration::from_secs(2), route.invalidated().cancelled())
        .await
        .unwrap();
    eventually(|| f.read(&["rule", "show"]).as_array().unwrap().len() == 3).await;
    assert_eq!(
        f.read(&["route", "show", "default"])[0]["gateway"],
        "192.168.50.3"
    );
    eprintln!(
        "NATIVE_NETNS_PASS unsafe destinations, nonzero marks, custom policy and multiple defaults rejected; gateway change invalidated without reverting external default"
    );
}
