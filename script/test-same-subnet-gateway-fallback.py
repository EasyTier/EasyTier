#!/usr/bin/env python3
"""Private Linux netns acceptance fixture for same-subnet gateway fallback.

Requires Python 3.11+, iproute2 (ip/tc/ss), root/CAP_SYS_ADMIN/CAP_NET_ADMIN/
CAP_NET_RAW, and kernel veth/bridge/clsact/flower support. Native modes also
need OpenSSL and ALREADY-BUILT matching Linux easytier-core/easytier-cli.
The easytier package's minimal feature set for both binaries is
management,cli,aes-gcm,smoltcp,socks5. Besides the CLI binary, `socks5` is
required by this revision's native gateway startup, including port forwarding;
`smoltcp` alone accepts the config but does not start a port-forward listener.

Modes (default: read-only check; unavailable/non-root prerequisites exit 77):
  topology   Real TCP/UDP sockets, no EasyTier. Proves direct L2 failure,
             A->G->B success with a marked socket, unaffected unmarked sockets,
             blocked reverse initiation, policy release, and namespace cleanup.
             ONLY this mode injects its own private-table /32 + fwmark lease.
  baseline   G-only bootstrap, authenticated A/B discovery, stable relay(2),
             exact random application payload through a no-TUN port forward.
  candidate  Same bootstrap and payload, but expects native authenticated P2P
             and a core-owned, target-only marked policy route. No manual A->B
             connector, route, or socket mark is supplied by this driver.

Candidate --case all runs positive, disabled (flag omitted), no-allow (other
IPv4 authorized), wrong-key, existing-32, disconnect, stop and network-change,
each in a fresh topology. --transport both uses separate native runs. Every
native case checks graceful stop cleanup BEFORE deleting its namespaces.
Failure/cancellation Rust tests and native Windows/macOS support are separate
gates, never implied by a Linux fixture pass. Kernel topology controls are
not evidence that the candidate or the baseline has been executed.

All writes/forwarding/sysctls/neighbors/filters are confined to four NEW owned
namespaces. The bridge itself is in a fourth switch namespace, with no host
veth, host bridge, TUN, NAT, public bootstrap, or production network access.
A single unidirectional A_MAC->B_MAC tc ingress DROP leaves B->A replies and
A->G->B forwarding possible. Pinned disposable neighbors prevent ARP expiry
from accidentally making the intended one-sided failure bidirectional.
Packet observation retains header metadata only; it never enables promiscuous
mode or stores packets/payloads. CLI output is allowlisted, not regex-redacted.
Raw logs/configs/keys stay in a new 0700 directory and are removed by default.
Do not attach --keep-private-logs files to an issue or PR.

Example (Linux; run sequentially against parent-built frozen artifacts):
  python3 script/test-same-subnet-gateway-fallback.py --self-test
  sudo python3 script/test-same-subnet-gateway-fallback.py --mode topology --transport both
  sudo python3 script/test-same-subnet-gateway-fallback.py --mode baseline \\
    --binary /ABS/baseline/easytier-core --transport both --observe 30
  sudo python3 script/test-same-subnet-gateway-fallback.py --mode candidate \\
    --binary /ABS/candidate/easytier-core --transport both --case all

Use --work-dir for an existing private task prefix; --evidence only creates a
NEW 0600 JSON file. No build, install, reboot, or production service operation.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import uuid
from urllib.parse import urlsplit


class FixtureError(RuntimeError):
    """A deliberately secret-free test failure label."""


def require(condition, label):
    if not condition:
        raise FixtureError(label)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def records(values):
    return {canonical(item) for item in values}


def as_int(value):
    return int(str(value), 16 if str(value).lower().startswith("0x") else 10)


def exact_host(value, target):
    return value in (target, target + "/32")


def validate_policy(before, after, target, gateway, active):
    """Reject unrelated route changes or unscoped native fallback policy."""
    require(records(before["main"]) == records(after["main"]), "main_routes_changed")
    additions = {}
    for field in ("routes", "rules"):
        old, new = records(before[field]), records(after[field])
        require(old <= new, "unrelated_" + field + "_removed")
        additions[field] = [json.loads(item) for item in sorted(new - old)]
    if not active:
        require(not any(additions.values()), "unexpected_policy_when_inactive")
        return {"routes": [], "rules": [], "marks": []}
    require(additions["routes"] and additions["rules"], "native_policy_missing")
    tables = set()
    for route in additions["routes"]:
        table = str(route.get("table", "main"))
        require(table not in ("main", "local", "default", "253", "254", "255"),
                "native_route_not_in_private_table")
        require(exact_host(route.get("dst"), target) and route.get("gateway") == gateway
                and route.get("dev") == "eth0", "native_route_not_target_only")
        tables.add(table)
    marks = set()
    for rule in additions["rules"]:
        require(exact_host(rule.get("dst"), target) and str(rule.get("table")) in tables,
                "native_rule_not_target_only")
        mark = as_int(rule.get("fwmark", "0"))
        mask = as_int(rule.get("fwmask", "0xffffffff"))
        require(mark != 0 and mask == 0xffffffff, "native_rule_not_exact_mark")
        marks.add(mark)
    return dict(additions, marks=sorted(marks))


# Workers use only disposable random bytes. Their stdout never contains keys.
ECHO_SERVER = r'''
import json, socket, struct, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
def tcp_client(c):
    try:
        c.settimeout(4)
        while True:
            data = c.recv(65536)
            if not data: break
            c.sendall(data)
    except OSError: pass
    finally: c.close()
def tcp_loop(s):
    while True:
        c, _ = s.accept()
        threading.Thread(target=tcp_client, args=(c,), daemon=True).start()
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind((host, port)); t.listen(32)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((host, port))
threading.Thread(target=tcp_loop, args=(t,), daemon=True).start()
print(json.dumps({'ready': True}), flush=True)
while True:
    data, addr = u.recvfrom(65536); u.sendto(data, addr)
'''

ECHO_CLIENT = r'''
import base64, hashlib, json, socket, struct, sys, time
p = json.loads(sys.argv[1]); payload = base64.b64decode(p['payload'])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if p['transport'] == 'tcp' else socket.SOCK_DGRAM)
s.settimeout(p.get('timeout', 1.0))
if p.get('mark'): s.setsockopt(socket.SOL_SOCKET, 36, struct.pack('=I', p['mark']))
r = {'success': False, 'sent_bytes': len(payload), 'sent_sha256': hashlib.sha256(payload).hexdigest()}
try:
    s.connect((p['host'], p['port'])); s.sendall(payload); received = b''
    while len(received) < len(payload):
        part = s.recv(len(payload)-len(received))
        if not part: break
        received += part
    r.update(success=received == payload, received_bytes=len(received),
             received_sha256=hashlib.sha256(received).hexdigest(),
             local=list(s.getsockname()), remote=list(s.getpeername()),
             socket_mark=s.getsockopt(socket.SOL_SOCKET, 36) & 0xffffffff)
except OSError as e: r['error_type'] = type(e).__name__
print(json.dumps(r), flush=True)
if r['success']: time.sleep(p.get('hold', 0))
s.close()
'''


PACKET_METADATA = r'''
import json, socket, struct, sys, time
source, target, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind(('eth0', 0))
print(json.dumps({'ready': True}), flush=True)
count = 0
while True:
    frame, _ = s.recvfrom(256)
    if len(frame) < 42 or frame[12:14] != b'\x08\x00': continue
    ihl = (frame[14] & 15) * 4; offset = 14 + ihl; proto = frame[23]
    if proto not in (6, 17) or len(frame) < offset + 20: continue
    if socket.inet_ntoa(frame[26:30]) != source or socket.inet_ntoa(frame[30:34]) != target: continue
    sport, dport = struct.unpack('!HH', frame[offset:offset+4])
    if dport != port: continue
    count += 1
    if count <= 512:
        print(json.dumps({'monotonic_ns': time.monotonic_ns(), 'protocol': 'tcp' if proto == 6 else 'udp',
                          'source_port': sport, 'destination_port': dport,
                          'destination_mac': ':'.join('%02x' % b for b in frame[:6]),
                          'tcp_flags': frame[offset+13] if proto == 6 else None}), flush=True)
'''


def packet_metadata(path):
    # Retain header fields only, never packet bytes or application payloads.
    return [json.loads(line) for line in path.read_bytes().split(b"\n")[:-1]
            if line and b'"ready"' not in line]


def run_command(argv, ns=None, check=True, timeout=10, data=None, env=None):
    if ns:
        argv = ["ip", "netns", "exec", ns] + list(argv)
    result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, env=env)
    if check and result.returncode:
        # iproute2/sysctl diagnostics contain no identity material. Do not expose
        # errors from EasyTier/openssl, which can include configurations or keys.
        tool = Path(argv[4] if ns else argv[0]).name
        suffix = ""
        if tool in ("ip", "tc", "sysctl"):
            suffix = ":" + result.stderr.decode(errors="replace").strip()[:240]
        raise FixtureError("command_failed_" + tool + "_" + str(result.returncode) + suffix)
    return result


def private_environment(home):
    env = {key: value for key, value in os.environ.items()
           if not key.lower().endswith("_proxy") and not key.startswith(("EASYTIER_", "ET_"))}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home), RUST_LOG="warn", NO_PROXY="*",
               HTTP_PROXY="", HTTPS_PROXY="", ALL_PROXY="")
    return env


def ip_json(args, ns=None):
    return json.loads(run_command(["ip", "-j"] + list(args), ns).stdout or b"[]")


def routing_snapshot(ns=None):
    return {"main": ip_json(["-4", "route", "show", "table", "main"], ns),
            "routes": ip_json(["-4", "route", "show", "table", "all"], ns),
            "rules": ip_json(["-4", "rule", "show"], ns)}


def host_snapshot():
    state = routing_snapshot()
    state["routes6"] = ip_json(["-6", "route", "show", "table", "all"])
    state["rules6"] = ip_json(["-6", "rule", "show"])
    state["links"] = [{key: item.get(key) for key in ("ifindex", "ifname", "address", "master")}
                      for item in ip_json(["link", "show"])]
    state["namespaces"] = sorted(item["name"] for item in ip_json(["netns", "list"]))
    names = ["net.ipv4.ip_forward", "net.ipv4.conf.all.send_redirects",
             "net.ipv4.conf.all.accept_redirects"]
    state["sysctls"] = {name: run_command(["sysctl", "-n", name]).stdout.decode().strip()
                        for name in names}
    return state


def stable_host(state):
    # Dynamic IPv6 lifetimes are not route mutations. Keep route identities,
    # tables, gateways, metrics, rules and host interfaces in the comparison.
    def clean(item):
        if isinstance(item, dict):
            return {key: clean(value) for key, value in item.items()
                    if key not in ("expires", "cache", "used", "lastuse", "age")}
        if isinstance(item, list):
            return sorted((clean(value) for value in item), key=canonical)
        return item
    return clean(state)


def file_hash(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def random_subnet(exclude):
    for _ in range(1000):
        network = ipaddress.ip_network("10.%d.%d.0/24" %
                                       (16 + secrets.randbelow(224), secrets.randbelow(256)))
        if not any(network.overlaps(item) for item in exclude):
            return network
    raise FixtureError("no_disjoint_private_subnet")


def socket_rows(text, pid, remote_ip=None):
    result = []
    for line in text.splitlines():
        if not re.search(r"\bpid=" + str(pid) + r"\b", line):
            continue
        if remote_ip and not re.search(r"(?<![\d.])" + re.escape(remote_ip) + r":\d+", line):
            continue
        match = re.search(r"\bfwmark:(0x[0-9a-fA-F]+|\d+)\b", line)
        fields = line.split()
        require(len(fields) >= 6, "unexpected_ss_row")
        result.append({"mark": as_int(match.group(1)) if match else 0,
                       "protocol": fields[0], "local": fields[4], "remote": fields[5], "line": line})
    return result


def wait_until(callback, seconds, label, interval=0.15):
    deadline = time.monotonic() + seconds
    while True:
        value = callback()
        if value:
            return value
        require(time.monotonic() < deadline, label)
        time.sleep(interval)


class PrivateFixture:
    """Every network write is inside one of four newly owned namespaces."""
    def __init__(self, args, evidence):
        self.args, self.evidence = args, evidence
        self.created, self.processes, self.open_logs = [], [], []
        self.prefix = "etgw" + secrets.token_hex(4)
        self.ns = {role: self.prefix + "-" + role for role in "sabg"}
        self.host_before = host_snapshot()
        exclude = [ipaddress.ip_network(route["dst"], strict=False)
                   for route in self.host_before["routes"]
                   if route.get("dst") not in (None, "default")]
        self.network = random_subnet(exclude)
        self.overlay = random_subnet(exclude + [self.network])
        self.mapped = random_subnet(exclude + [self.network, self.overlay])
        self.root = Path(tempfile.mkdtemp(prefix=self.prefix + "-", dir=args.work_dir))
        self.root_inode = self.root.stat().st_ino
        self.ip = {role: str(self.network[number]) for role, number in (("g", 1), ("a", 10), ("b", 20))}
        mac_prefix = "02:" + ":".join("%02x" % part for part in secrets.token_bytes(4))
        self.mac = {role: mac_prefix + ":%02x" % num for role, num in (("g", 1), ("a", 10), ("b", 20))}
        evidence.update(namespaces=self.ns, underlay=str(self.network), physical_ipv4=self.ip,
                        macs=self.mac, host_before=self.host_before, processes=[], stages={})

    def command(self, role, argv, **kwargs):
        return run_command(argv, self.ns[role], **kwargs)

    def setup(self):
        for role in "sabg":
            name = self.ns[role]
            run_command(["ip", "netns", "add", name])
            self.created.append((name, Path("/run/netns", name).stat().st_ino))
            self.command(role, ["ip", "link", "set", "lo", "up"])
            self.command(role, ["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"])
        self.command("s", ["ip", "link", "add", "br0", "type", "bridge", "stp_state", "0"])
        self.command("s", ["ip", "link", "set", "br0", "up"])
        for role in "abg":
            self.command("s", ["ip", "link", "add", "sw-" + role, "type", "veth",
                               "peer", "name", "to-" + role])
            self.command("s", ["ip", "link", "set", "to-" + role, "netns", self.ns[role]])
            self.command(role, ["ip", "link", "set", "to-" + role, "name", "eth0"])
            self.command(role, ["ip", "link", "set", "eth0", "address", self.mac[role]])
            self.command(role, ["ip", "addr", "add", self.ip[role] + "/24", "dev", "eth0"])
            self.command(role, ["ip", "link", "set", "eth0", "up"])
            self.command("s", ["ip", "link", "set", "sw-" + role, "master", "br0"])
            self.command("s", ["ip", "link", "set", "sw-" + role, "up"])
            # ip_forward can reset IPv4 defaults; set it before redirect/rpf
            # policy, never in the initial host namespace.
            self.command(role, ["sysctl", "-qw", "net.ipv4.ip_forward=" + ("1" if role == "g" else "0")])
            for scope in ("all", "default", "eth0"):
                self.command(role, ["sysctl", "-qw", "net.ipv4.conf." + scope + ".rp_filter=0",
                                    "net.ipv4.conf." + scope + ".accept_redirects=0",
                                    "net.ipv4.conf." + scope + ".send_redirects=0"])
            if role != "g":
                self.command(role, ["ip", "route", "add", "default", "via", self.ip["g"], "dev", "eth0"])
        # Pin only these disposable neighbors: an A->B unicast ARP response
        # would also be dropped and could otherwise expire B's return path.
        for role in "abg":
            for remote in "abg":
                if role != remote:
                    self.command(role, ["ip", "neigh", "add", self.ip[remote], "lladdr", self.mac[remote],
                                        "nud", "permanent", "dev", "eth0"])
        # The bridge ingress rule sees original Ethernet addresses. Broadcast
        # ARP and G->B forwarded frames are NOT dropped; B->A remains allowed.
        self.command("s", ["tc", "qdisc", "add", "dev", "sw-a", "clsact"])
        self.command("s", ["tc", "filter", "add", "dev", "sw-a", "ingress", "protocol", "all",
                           "pref", "1", "flower", "src_mac", self.mac["a"], "dst_mac", self.mac["b"],
                           "action", "drop"])
        # A fixture-owned unrelated host route makes accidental broad cleanup
        # visible independently of the fixture's default/main route comparison.
        self.command("a", ["ip", "route", "add", "blackhole", str(self.network[99]) + "/32",
                           "metric", "4242"])
        self.evidence["l2_drop"] = {"direction": "A_MAC->B_MAC only", "backend": "tc flower",
                                    "source": self.mac["a"], "destination": self.mac["b"]}
        self.initial = {role: routing_snapshot(self.ns[role]) for role in "abg"}
        self.evidence["initial_routes"] = self.initial

    def start(self, role, argv, label, extra_env=None):
        log_path = self.root / (label + ".log")
        handle = open(log_path, "wb")
        self.open_logs.append(handle)
        home = self.root / ("home-" + label)
        home.mkdir(mode=0o700)
        env = private_environment(home)
        env.update(extra_env or {})
        proc = subprocess.Popen(["ip", "netns", "exec", self.ns[role]] + list(argv),
                                stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
                                start_new_session=True, cwd=self.root, env=env)
        record = {"role": role, "label": label, "pid": proc.pid, "pgid": proc.pid,
                  "log": log_path.name}
        self.processes.append((proc, record, log_path))
        self.evidence["processes"].append(record)
        return proc, log_path

    def stop(self, proc, graceful=False):
        if proc.poll() is None:
            require(os.getpgid(proc.pid) == proc.pid, "owned_process_group_changed")
            os.killpg(proc.pid, signal.SIGINT if graceful else signal.SIGTERM)
            try:
                proc.wait(timeout=8 if graceful else 3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3)
                require(not graceful, "core_required_forced_kill")
        if graceful:
            require(proc.returncode == 0, "core_nonzero_graceful_exit")
        for child, record, _ in self.processes:
            if child is proc:
                record["returncode"] = proc.returncode

    def worker_ready(self, proc, path):
        def ready():
            require(proc.poll() is None, "worker_exited_before_ready")
            return b'"ready": true' in path.read_bytes()
        wait_until(ready, 5, "worker_readiness_timeout")

    def server(self, role, host, port, label):
        proc, path = self.start(role, [sys.executable, "-u", "-c", ECHO_SERVER, host, str(port)], label)
        self.worker_ready(proc, path)
        return proc

    def probe(self, role, host, port, transport, mark=0, hold=False):
        payload = secrets.token_bytes(1024 if transport == "udp" else 8192)
        params = {"host": host, "port": port, "transport": transport, "mark": mark,
                  "payload": base64.b64encode(payload).decode(), "hold": 5 if hold else 0}
        argv = [sys.executable, "-u", "-c", ECHO_CLIENT, canonical(params)]
        if hold:
            label = "probe-" + secrets.token_hex(3)
            proc, path = self.start(role, argv, label)
            def result():
                raw = path.read_bytes().split(b"\n", 1)[0]
                return json.loads(raw) if raw else None
            output = wait_until(result, 5, "probe_result_timeout")
            output["pid"] = proc.pid
            return output, proc
        return json.loads(self.command(role, argv, timeout=5).stdout)

    def sockets(self, role, proc, remote_ip=None):
        raw = self.command(role, ["ss", "-H", "-O", "-n", "-t", "-u", "-a", "-e", "-p"]).stdout.decode()
        return socket_rows(raw, proc.pid, remote_ip)

    def drop_stats(self):
        return json.loads(self.command("s", ["tc", "-j", "-s", "filter", "show", "dev", "sw-a", "ingress"]).stdout)

    def cleanup(self):
        errors = []
        for proc, record, path in reversed(self.processes):
            try:
                self.stop(proc)
                record["log_sha256"] = file_hash(path)
            except Exception as error:
                errors.append("process_cleanup_" + type(error).__name__)
        for handle in self.open_logs:
            handle.close()
        for name, inode in reversed(self.created):
            try:
                entry = Path("/run/netns", name)
                require(entry.exists() and entry.stat().st_ino == inode, "namespace_ownership_changed")
                pids = run_command(["ip", "netns", "pids", name]).stdout.split()
                require(not pids, "namespace_contains_untracked_processes")
                run_command(["ip", "netns", "delete", name])
            except Exception as error:
                errors.append("namespace_cleanup_" + type(error).__name__)
        after = None
        try:
            after = host_snapshot()
            unchanged = stable_host(self.host_before) == stable_host(after)
            self.evidence["host_after"] = after
            self.evidence["host_unchanged"] = unchanged
            if not unchanged:
                errors.append("host_network_state_changed")
        except Exception as error:
            errors.append("host_verification_" + type(error).__name__)
            self.evidence["host_unchanged"] = False
        if not self.args.keep_private_logs:
            try:
                require(not self.root.is_symlink() and self.root.stat().st_ino == self.root_inode,
                        "private_directory_ownership_changed")
                shutil.rmtree(self.root)
            except Exception as error:
                errors.append("directory_cleanup_" + type(error).__name__)
        self.evidence["cleanup"] = {"errors": errors, "private_directory": str(self.root),
                                    "private_directory_removed": not self.root.exists(),
                                    "logs_retained": self.args.keep_private_logs,
                                    "namespaces_absent": bool(after is not None) and
                                    not any(name in after["namespaces"] for name, _ in self.created),
                                    "processes_exited": all(proc.poll() is not None for proc, _, _ in self.processes)}
        return not errors


def topology_acceptance(fixture, transports):
    f = fixture
    f.server("a", f.ip["a"], 19001, "echo-a")
    f.server("b", f.ip["b"], 19001, "echo-b")
    observer, metadata_path = f.start("a", [sys.executable, "-u", "-c", PACKET_METADATA,
                                          f.ip["a"], f.ip["b"], "19001"], "underlay-metadata")
    f.worker_ready(observer, metadata_path)
    before = routing_snapshot(f.ns["a"])
    output = f.evidence["stages"]
    for proto in transports:
        forward = f.probe("a", f.ip["b"], 19001, proto)
        reverse = f.probe("b", f.ip["a"], 19001, proto)
        output[proto + "_direct"] = forward
        output[proto + "_reverse_initiation"] = reverse
        require(not forward["success"], "direct_L2_unexpectedly_works")
        require(not reverse["success"], "reverse_initiation_unexpectedly_works")
    mark, table, priority = 0xe7000000 | secrets.randbelow(0xfffffe) + 1, 31001, 19000
    f.command("a", ["ip", "route", "add", f.ip["b"] + "/32", "via", f.ip["g"], "dev", "eth0",
                     "onlink", "table", str(table), "proto", "static"])
    f.command("a", ["ip", "rule", "add", "priority", str(priority), "to", f.ip["b"] + "/32",
                     "fwmark", str(mark) + "/0xffffffff", "lookup", str(table)])
    active = routing_snapshot(f.ns["a"])
    output["topology_policy"] = validate_policy(before, active, f.ip["b"], f.ip["g"], True)
    output["marked_route_get"] = ip_json(["-4", "route", "get", f.ip["b"], "mark", str(mark)], f.ns["a"])
    output["unmarked_route_get"] = ip_json(["-4", "route", "get", f.ip["b"]], f.ns["a"])
    for proto in transports:
        result, client = f.probe("a", f.ip["b"], 19001, proto, mark=mark, hold=True)
        output[proto + "_gateway"] = result
        require(result["success"] and result["socket_mark"] == mark, "marked_gateway_payload_failed")
        rows = f.sockets("a", client, f.ip["b"])
        output[proto + "_marked_socket"] = rows
        require(any(row["mark"] == mark for row in rows), "marked_socket_not_observed")
        # The rule must not turn an unrelated/unmarked application direct.
        unmarked = f.probe("a", f.ip["b"], 19001, proto)
        output[proto + "_unmarked_during_lease"] = unmarked
        require(not unmarked["success"], "lease_leaked_to_unmarked_socket")
        f.stop(client)
    f.command("a", ["ip", "rule", "del", "priority", str(priority), "to", f.ip["b"] + "/32",
                     "fwmark", str(mark) + "/0xffffffff", "lookup", str(table)])
    f.command("a", ["ip", "route", "del", f.ip["b"] + "/32", "via", f.ip["g"], "dev", "eth0",
                     "table", str(table), "proto", "static"])
    restored = routing_snapshot(f.ns["a"])
    output["policy_after_release"] = validate_policy(before, restored, f.ip["b"], f.ip["g"], False)
    for proto in transports:
        result = f.probe("a", f.ip["b"], 19001, proto)
        output[proto + "_after_release"] = result
        require(not result["success"], "unmarked_path_survived_release")
    output["l2_drop_counters"] = f.drop_stats()
    output["underlay_packet_metadata"] = packet_metadata(metadata_path)
    for proto in transports:
        direct = [p for p in output["underlay_packet_metadata"]
                  if p["protocol"] == proto and p["destination_mac"] == f.mac["b"]]
        routed = [p for p in output["underlay_packet_metadata"]
                  if p["protocol"] == proto and p["destination_mac"] == f.mac["g"]]
        require(direct and routed and direct[0]["monotonic_ns"] < routed[0]["monotonic_ns"],
                "header_observer_missed_direct_then_gateway_path")
    f.evidence["native_easytier_executed"] = False
    f.evidence["pending_gates"] = ["baseline_relay", "candidate_native_p2p", "correct_peer_identity",
                                    "candidate_socket_mark", "candidate_negatives", "candidate_lifecycle_cleanup"]



def unwrap_cli(raw):
    if isinstance(raw, list) and len(raw) == 1 and isinstance(raw[0], dict) and "result" in raw[0]:
        return raw[0]["result"]
    return raw


def public_bytes(value):
    try:
        result = bytes(value) if isinstance(value, list) else base64.b64decode(value, validate=True)
        return result if len(result) == 32 else b""
    except (ValueError, TypeError):
        return b""


def url_value(value):
    raw = value.get("url", "") if isinstance(value, dict) else value or ""
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
        host = "[" + host + "]" if ":" in host else host
        return parsed.scheme + "://" + host + (":" + str(parsed.port) if parsed.port else "") if raw else ""
    except (ValueError, TypeError):
        return "invalid-url"


def socket_matches_connection(row, conn):
    try:
        local = urlsplit(conn["local"])
        remote = urlsplit(conn["resolved_remote"] or conn["remote"])
        if row["protocol"] != remote.scheme or not local.port:
            return False
        if not row["local"].endswith(":" + str(local.port)):
            return False
        # UDP session peers live in userspace. Correlate the dedicated socket's
        # local port to the authenticated tunnel rather than inventing ss peers.
        return (row["remote"] == remote.hostname + ":" + str(remote.port)
                or (remote.scheme == "udp" and row["remote"] in ("0.0.0.0:*", "*:*")))
    except (KeyError, ValueError, TypeError):
        return False


def path_view(raw, target_id, expected_public):
    """Allowlisted CLI view: never return the embedded node configuration."""
    raw = unwrap_cli(raw)
    if isinstance(raw, list):
        pairs = raw  # Actual `-v -o json peer` output on the pinned baseline.
    elif isinstance(raw, dict):
        pairs = raw.get("peer_routes", [])
    else:
        return {"direct_verified": False, "present": False}
    candidates = [pair for pair in pairs if (pair.get("route") or {}).get("peer_id") == target_id]
    if len(candidates) != 1:
        return {"direct_verified": False, "present": False}
    pair = candidates[0]
    route, peer = pair.get("route") or {}, pair.get("peer") or {}
    expected = public_bytes(expected_public)
    conns = []
    for conn in peer.get("conns", []):
        key = public_bytes(conn.get("noise_remote_static_pubkey"))
        auth = conn.get("secure_auth_level", 0)
        verified_auth = auth in (2, 3, "PeerVerified", "NetworkSecretConfirmed")
        tunnel = conn.get("tunnel") or {}
        conns.append({"peer_id": conn.get("peer_id"), "conn_id": conn.get("conn_id"),
                      "closed": bool(conn.get("is_closed", False)),
                      "is_client": bool(conn.get("is_client", False)),
                      "secure_auth_level": auth,
                      "public_key_sha256": hashlib.sha256(key).hexdigest() if key else None,
                      "verified_expected_key": bool(expected) and key == expected,
                      "authenticated": verified_auth,
                      "remote": url_value(tunnel.get("remote_addr")),
                      "resolved_remote": url_value(tunnel.get("resolved_remote_addr")),
                      "local": url_value(tunnel.get("local_addr")),
                      "transport": tunnel.get("tunnel_type"),
                      "rx_bytes": (conn.get("stats") or {}).get("rx_bytes", 0),
                      "tx_bytes": (conn.get("stats") or {}).get("tx_bytes", 0)})
    direct = (route.get("next_hop_peer_id") == target_id and route.get("cost") == 1
              and peer.get("peer_id") == target_id
              and any(conn["peer_id"] == target_id and not conn["closed"] and conn["authenticated"]
                      and conn["verified_expected_key"] for conn in conns))
    return {"present": True, "peer_id": route.get("peer_id"),
            "next_hop_peer_id": route.get("next_hop_peer_id"), "cost": route.get("cost"),
            "hostname": route.get("hostname"), "conns": conns, "direct_verified": direct}


def generate_identity():
    """Generate an owned X25519 identity with OpenSSL; never print DER or keys."""
    private_der = run_command(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"]).stdout
    public_der = run_command(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                             data=private_der).stdout
    require(private_der.startswith(bytes.fromhex("302e020100300506032b656e04220420"))
            and len(private_der) == 48, "unexpected_private_key_encoding")
    require(public_der.startswith(bytes.fromhex("302a300506032b656e032100"))
            and len(public_der) == 44, "unexpected_public_key_encoding")
    return (base64.b64encode(private_der[-32:]).decode(),
            base64.b64encode(public_der[-32:]).decode())


def make_node_config(role, hostname, ipv4, listener, relay_uri, relay_public,
                     network_name, network_secret, keypair, targets=None):
    """A/B connect ONLY to G. Never add an A->B connector to trigger fallback."""
    peers = "[]" if role == "g" else "[{ uri = %s, peer_public_key = %s }]" % (
        json.dumps(relay_uri), json.dumps(relay_public))
    lines = ["instance_name = " + json.dumps(hostname), "instance_id = " + json.dumps(str(uuid.uuid4())),
             "hostname = " + json.dumps(hostname), "ipv4 = " + json.dumps(ipv4),
             "listeners = " + json.dumps([listener]), "peer = " + peers,
             "exit_nodes = []", "stun_servers = []", "tcp_stun_servers = []", "stun_servers_v6 = []",
             "tcp_whitelist = [\"22002\"]" if role == "b" else "tcp_whitelist = []",
             "udp_whitelist = []", "[network_identity]", "network_name = " + json.dumps(network_name),
             "network_secret = " + json.dumps(network_secret), "[secure_mode]", "enabled = true",
             "local_private_key = " + json.dumps(keypair[0]), "local_public_key = " + json.dumps(keypair[1]),
             "[flags]", "no_tun = true", "use_smoltcp = true", "enable_ipv6 = false",
             "enable_exit_node = false", "accept_dns = false", "disable_upnp = true",
             "disable_p2p = false", "disable_udp_hole_punching = true",
             "disable_tcp_hole_punching = true", "disable_sym_hole_punching = true",
             "private_mode = true", "multi_thread = false", "latency_first = false",
             "encryption_algorithm = \"aes-gcm\"", "default_protocol = " + json.dumps(urlsplit(listener).scheme)]
    if targets is not None:
        lines.append("gateway_fallback_targets = " + json.dumps(targets))
    return "\n".join(lines) + "\n"


def normalize_linkdown(snapshot):
    """Ignore ONLY our explicit link-down flag when checking retained routes."""
    snapshot = json.loads(canonical(snapshot))
    for field in ("main", "routes"):
        for route in snapshot[field]:
            if "flags" in route:
                route["flags"] = [flag for flag in route["flags"] if flag != "linkdown"]
    return snapshot


class EasyTierRun:
    """Native acceptance driver; never used in topology/check/self-test modes."""
    def __init__(self, fixture, transport, case):
        self.f, self.transport, self.case = fixture, transport, case
        self.out = fixture.evidence["stages"]
        self.keys = {role: generate_identity() for role in "gab"}
        self.procs, self.ids, self.nodes = {}, {}, {}
        self.mapping = None
        if fixture.args.mode == "candidate" and case != "disabled":
            target = fixture.ip["b"] if case != "no-allow" else str(fixture.network[21])
            public = generate_identity()[1] if case == "wrong-key" else self.keys["b"][1]
            self.mapping = target + "=" + public

    def cli(self, role, command, optional=False):
        # Non-verbose JSON is a display table: it omits peer IDs, next hops,
        # authentication and public keys. Request actual PeerRoutePair records.
        verbose = ["-v"] if command[0] == "peer" else []
        result = self.f.command(role, [str(self.f.args.cli_binary), "-p", "127.0.0.1:15888",
                                      "-o", "json"] + verbose + list(command), check=False, timeout=5,
                                env=private_environment(self.f.root))
        (self.f.root / ("cli-" + role + "-" + command[0] + ".private.json")).write_bytes(result.stdout)
        if result.returncode:
            if optional:
                return None
            raise FixtureError("cli_command_failed_" + role + "_" + command[0])
        try:
            return unwrap_cli(json.loads(result.stdout))
        except ValueError:
            if optional:
                return None
            raise FixtureError("cli_invalid_json_" + role + "_" + command[0]) from None

    def start(self):
        f = self.f
        if self.case == "network-change":
            self.calibrate_network_change()
        if self.case == "existing-32":
            f.command("a", ["ip", "route", "add", f.ip["b"] + "/32", "dev", "eth0",
                            "proto", "static", "metric", "4242"])
            f.initial["a"] = routing_snapshot(f.ns["a"])
            self.out["preexisting_32"] = f.initial["a"]
        f.server("a", f.ip["a"], 19001, "physical-echo-a")
        f.server("b", f.ip["b"], 19001, "physical-echo-b")
        forward = f.probe("a", f.ip["b"], 19001, self.transport)
        reverse = f.probe("b", f.ip["a"], 19001, self.transport)
        self.out["pre_core_physical_checks"] = {"forward": forward, "reverse_initiation": reverse}
        require(not forward["success"] and not reverse["success"], "physical_isolation_control_failed")
        f.server("b", "127.0.0.1", 22002, "application-echo-b")
        observer, self.metadata_path = f.start("a", [sys.executable, "-u", "-c", PACKET_METADATA,
                                                    f.ip["a"], f.ip["b"], "19090"], "underlay-metadata")
        f.worker_ready(observer, self.metadata_path)
        network_name, network_secret = f.prefix, secrets.token_urlsafe(40)
        relay_uri = self.transport + "://" + f.ip["g"] + ":19090"
        for role in "gba":
            ipv4 = str(f.overlay[{"g": 1, "a": 10, "b": 20}[role]]) + "/24"
            targets = self.mapping if role == "a" else None
            config = make_node_config(role, f.prefix + "-" + role, ipv4,
                                      self.transport + "://" + f.ip[role] + ":19090",
                                      relay_uri, self.keys["g"][1], network_name, network_secret,
                                      self.keys[role], targets)
            path = f.root / (role + ".toml")
            path.write_text(config)
            argv = [str(f.args.binary), "-c", str(path), "--rpc-portal", "127.0.0.1:15888",
                    "--secure-mode", "true"]
            if role == "b":
                argv += ["--proxy-networks", "127.0.0.1/32->" + str(f.mapped[3]) + "/32"]
            if role == "a":
                argv += ["--port-forward", "tcp://127.0.0.1:22001/" + str(f.mapped[3]) + ":22002"]
            checked = f.command(role, argv + ["--check-config"], check=False, timeout=15,
                                env=private_environment(f.root))
            (f.root / (role + "-check.private.log")).write_bytes(checked.stdout + checked.stderr)
            require(checked.returncode == 0, "core_config_check_failed_" + role)
            proc, _ = f.start(role, argv, "core-" + role)
            self.procs[role] = proc
            f.evidence["native_easytier_executed"] = True
            def ready():
                require(proc.poll() is None, "core_exited_before_management_" + role)
                return self.cli(role, ["node"], optional=True)
            node = wait_until(ready, 20, "core_management_timeout_" + role)
            require(isinstance(node, dict) and node.get("peer_id"), "unexpected_node_schema")
            effective = tomllib.loads(node.get("config", ""))
            secure = effective.get("secure_mode", {})
            flags = effective.get("flags", {})
            require(secure.get("enabled") is True and secure.get("local_public_key") == self.keys[role][1]
                    and bool(secure.get("local_private_key")), "effective_secure_identity_missing")
            require(flags.get("no_tun") is True and not flags.get("disable_p2p", False), "effective_path_flags_wrong")
            require(flags.get("gateway_fallback_targets", "") == (targets or ""), "effective_fallback_targets_wrong")
            actual_peers = effective.get("peer", [])
            require([peer["uri"] for peer in actual_peers] == ([] if role == "g" else [relay_uri]),
                    "unexpected_manual_connector")
            self.ids[role] = node["peer_id"]
            self.nodes[role] = {key: node.get(key) for key in ("peer_id", "hostname", "ipv4_addr", "version", "listeners")}
        require(len(set(self.ids.values())) == 3, "peer_id_collision")
        self.out["nodes"] = self.nodes
        self.out["bootstrap_only"] = True
        self.out["public_key_sha256"] = {role: hashlib.sha256(public_bytes(pair[1])).hexdigest()
                                           for role, pair in self.keys.items()}
        self.out["mapped_backend"] = str(f.mapped[3]) + "/32"
        self.out["overlay_subnet"] = str(f.overlay)
        self.out["secure_identity_from_owned_local_keys"] = True

    def calibrate_network_change(self):
        """Measure this kernel's link-down effect before starting any core."""
        f = self.f
        before = routing_snapshot(f.ns["a"])
        validate_policy(f.initial["a"], before, f.ip["b"], f.ip["g"], False)
        f.command("a", ["ip", "link", "set", "eth0", "down"])
        after_down = routing_snapshot(f.ns["a"])
        self.out["network_change_control"] = {"before": before, "after_down": after_down,
                                               "native_easytier_executed": False}
        f.command("a", ["ip", "link", "set", "eth0", "up"])
        after_up = routing_snapshot(f.ns["a"])
        # Linux can remove the fixture-owned default route when eth0 goes down.
        # Restore only that known route, before any EasyTier process is started.
        if not any(route.get("dst") == "default" for route in after_up["main"]):
            f.command("a", ["ip", "route", "add", "default", "via", f.ip["g"], "dev", "eth0"])
        restored = routing_snapshot(f.ns["a"])
        self.out["network_change_control"]["restored_before_core_start"] = restored
        validate_policy(before, restored, f.ip["b"], f.ip["g"], False)

    def views(self):
        raw = {role: self.cli(role, ["peer"]) for role in "ab"}
        result = {"a_to_b": path_view(raw["a"], self.ids["b"], self.keys["b"][1]),
                  "b_to_a": path_view(raw["b"], self.ids["a"], self.keys["a"][1]),
                  "a_to_g": path_view(raw["a"], self.ids["g"], self.keys["g"][1]),
                  "b_to_g": path_view(raw["b"], self.ids["g"], self.keys["g"][1])}
        self.out["latest_peer_paths"] = result
        return result

    def native_expected(self):
        return self.f.args.mode == "candidate" and self.case in ("positive", "disconnect", "stop", "network-change")

    def check_paths(self, paths):
        require(paths["a_to_g"]["direct_verified"] and paths["b_to_g"]["direct_verified"], "secure_bootstrap_path_missing")
        if self.native_expected():
            return paths["a_to_b"]["direct_verified"] and paths["b_to_a"]["direct_verified"]
        for source, target in (("a_to_b", "b"), ("b_to_a", "a")):
            path = paths[source]
            require(not path["direct_verified"], "unexpected_direct_path_in_negative")
            if not (path["present"] and path.get("next_hop_peer_id") == self.ids["g"] and path.get("cost") == 2):
                return False
        return True

    def converge(self):
        def ready():
            paths = self.views()
            # Bootstrap and membership converge independently of the fallback.
            if not (paths["a_to_g"]["direct_verified"] and paths["b_to_g"]["direct_verified"]):
                return None
            return paths if self.check_paths(paths) else None
        paths = wait_until(ready, self.f.args.timeout, "peer_path_convergence_timeout", interval=0.5)
        if not self.native_expected():
            deadline = time.monotonic() + self.f.args.observe
            count = 0
            while time.monotonic() < deadline:
                require(self.check_paths(self.views()), "relay_path_changed_during_observation")
                validate_policy(self.f.initial["a"], routing_snapshot(self.f.ns["a"]), self.f.ip["b"], self.f.ip["g"], False)
                count += 1
                time.sleep(0.5)
            self.out["stable_relay_observation"] = {"seconds": self.f.args.observe, "samples": count}
        self.out["accepted_peer_paths"] = paths
        self.out["path_result"] = "native-p2p" if self.native_expected() else "relay(2)"

    def payload(self):
        # Preserve bounded capability evidence even if payload calibration
        # fails. Some builds accept port-forward config but omit its runtime.
        self.out["pre_application_socket_metadata"] = {
            role: self.f.sockets(role, proc) for role, proc in self.procs.items()}
        self.out["pre_application_routes"] = {
            role: routing_snapshot(self.f.ns[role]) for role in "abg"}
        self.out["underlay_packet_metadata"] = packet_metadata(self.metadata_path)
        attempts = []
        def exchange():
            result = self.f.probe("a", "127.0.0.1", 22001, "tcp")
            attempts.append(result)
            return result if result["success"] else None
        self.out["application_attempts"] = attempts
        result = wait_until(exchange, 15, "exact_application_payload_failed", interval=0.2)
        require(result["sent_sha256"] == result["received_sha256"] and result["received_bytes"] == 8192,
                "application_payload_mismatch")
        self.out["application_exact_random_payload"] = True

    def check_native_policy(self):
        f = self.f
        active = routing_snapshot(f.ns["a"])
        policy = validate_policy(f.initial["a"], active, f.ip["b"], f.ip["g"], self.native_expected())
        self.out["routes_at_accepted_path"] = active
        self.out["accepted_policy"] = policy
        for role in "bg":
            require(routing_snapshot(f.ns[role]) == f.initial[role], "unrelated_peer_routes_changed_" + role)
        rows = {role: f.sockets(role, proc) for role, proc in self.procs.items()}
        self.out["socket_metadata"] = rows
        if self.native_expected():
            marks = policy["marks"]
            paths = self.views()
            require(self.check_paths(paths), "native_path_disappeared_during_payload")
            self.out["post_payload_peer_paths"] = paths
            target_conns = [c for c in paths["a_to_b"]["conns"] if not c["closed"]
                            and c["authenticated"] and c["verified_expected_key"] and c["peer_id"] == self.ids["b"]]
            relay_conns = paths["a_to_g"]["conns"]
            marked = [row for row in rows["a"] if row["mark"]]
            require(marked and all(row["mark"] in marks and
                                   any(socket_matches_connection(row, conn) for conn in target_conns) and
                                   not any(socket_matches_connection(row, conn) for conn in relay_conns)
                                   for row in marked), "mark_applied_to_nonfallback_socket_or_missing")
            for mark in marks:
                lookup = ip_json(["-4", "route", "get", f.ip["b"], "mark", str(mark)], f.ns["a"])
                require(any(route.get("gateway") == f.ip["g"] for route in lookup), "marked_lookup_not_gateway")
            for source, target, initiating in (("a_to_b", "b", True), ("b_to_a", "a", False)):
                good = [conn for conn in paths[source]["conns"] if conn["authenticated"]
                        and conn["verified_expected_key"] and not conn["closed"]
                        and conn["peer_id"] == self.ids[target]]
                require(any(conn["is_client"] == initiating and
                            urlsplit(conn["resolved_remote"] or conn["remote"]).hostname == f.ip[target] and
                            urlsplit(conn["resolved_remote"] or conn["remote"]).scheme == self.transport
                            for conn in good), "wrong_physical_peer_transport_or_initiator")
        else:
            require(all(not row["mark"] for row in rows["a"]), "unexpected_mark_in_negative")
        require(all(not row["mark"] for role in "bg" for row in rows[role]), "mark_leaked_to_other_peer")
        unmarked = ip_json(["-4", "route", "get", f.ip["b"]], f.ns["a"])
        require(all(not route.get("gateway") for route in unmarked), "unmarked_lookup_changed")
        self.out["unmarked_route_get"] = unmarked
        control = f.probe("a", f.ip["b"], 19001, self.transport)
        self.out["unmarked_physical_during_path"] = control
        require(not control["success"], "fallback_leaked_to_unrelated_application")
        self.out["l2_drop_counters"] = f.drop_stats()
        packets = packet_metadata(self.metadata_path)
        self.out["underlay_packet_metadata"] = packets
        direct = [p for p in packets if p["protocol"] == self.transport
                  and p["destination_mac"] == f.mac["b"]
                  and (self.transport == "udp" or p["tcp_flags"] & 0x12 == 0x02)]
        routed = [p for p in packets if p["protocol"] == self.transport
                  and p["destination_mac"] == f.mac["g"]]
        require(direct, "ordinary_direct_attempt_not_observed")
        if self.native_expected():
            require(routed and direct[0]["monotonic_ns"] < routed[0]["monotonic_ns"],
                    "native_gateway_path_did_not_follow_ordinary_attempt")
        else:
            require(not routed, "gateway_attempt_in_negative")

    def lifecycle(self):
        f = self.f
        before = f.initial["a"]
        changed_link = self.case == "network-change"
        if changed_link:
            # Compare against the independently measured no-core effect, not
            # the pre-down main routes, and never filter out arbitrary changes.
            control = self.out["network_change_control"]
            validate_policy(before, control["before"], f.ip["b"], f.ip["g"], False)
            before = control["after_down"]
        if self.case == "disconnect":
            f.stop(self.procs["b"], graceful=True)
        elif changed_link:
            f.command("a", ["ip", "link", "set", "eth0", "down"])
        if self.case in ("disconnect", "network-change"):
            def released():
                snapshot = routing_snapshot(f.ns["a"])
                self.out["routes_after_" + self.case] = snapshot
                try:
                    validate_policy(before, snapshot, f.ip["b"], f.ip["g"], False)
                except FixtureError:
                    return False
                raw = self.cli("a", ["peer"])
                view = path_view(raw, self.ids["b"], self.keys["b"][1])
                self.out["peer_after_" + self.case] = view
                return not any(not conn["closed"] and conn["verified_expected_key"] for conn in view.get("conns", []))
            wait_until(released, f.args.timeout, "native_lease_or_stream_survived_" + self.case, interval=0.25)
            self.out[self.case + "_cleaned_before_namespace_delete"] = True
        # All integration cases prove graceful instance-stop cleanup BEFORE the
        # namespace goes away; namespace deletion alone is not lease evidence.
        f.stop(self.procs["a"], graceful=True)
        after = routing_snapshot(f.ns["a"])
        # Keep failure evidence too: namespace deletion is not normal-stop cleanup.
        self.out["routes_after_core_stop"] = after
        validate_policy(before, after, f.ip["b"], f.ip["g"], False)
        self.out["stop_cleaned_before_namespace_delete"] = True
        for role in "bg":
            f.stop(self.procs[role], graceful=True)
            require(routing_snapshot(f.ns[role]) == f.initial[role], "peer_cleanup_changed_unrelated_routes_" + role)


def native_acceptance(fixture, transport, case):
    run = EasyTierRun(fixture, transport, case)
    run.start()
    run.converge()
    run.payload()
    run.check_native_policy()
    run.lifecycle()
    fixture.evidence["native_log_event_counts"] = {
        role: {label: (fixture.root / ("core-" + role + ".log")).read_bytes().lower().count(marker)
               for label, marker in (("gateway_fallback", b"gateway_fallback"),
                                     ("gateway_fallback_words", b"gateway fallback"))}
        for role in "abg"}
    fixture.evidence["pending_gates"] = ["other_cases_or_transports_not_selected",
                                         "failure_and_cancellation_rust_tests", "non_linux_platforms"]


class FixtureUnitTests(unittest.TestCase):
    def setUp(self):
        self.target, self.gateway = "10.119.37.20", "10.119.37.1"
        self.before = {
            "main": [{"dst": "default", "gateway": self.gateway, "dev": "eth0"}],
            "routes": [{"dst": "default", "gateway": self.gateway, "dev": "eth0"}],
            "rules": [{"priority": 32766, "table": "main", "src": "all"}],
        }
        self.after = json.loads(canonical(self.before))
        self.after["routes"].append({"dst": self.target, "gateway": self.gateway,
                                      "dev": "eth0", "table": 31001})
        self.after["rules"].append({"priority": 19000, "dst": self.target,
                                     "src": "all", "fwmark": "0x1a2b", "table": 31001})

    def test_policy_accepts_only_marked_private_destination(self):
        result = validate_policy(self.before, self.after, self.target, self.gateway, True)
        self.assertEqual(result["marks"], [6699])

    def test_policy_rejects_unmarked_rule(self):
        del self.after["rules"][-1]["fwmark"]
        with self.assertRaises(FixtureError):
            validate_policy(self.before, self.after, self.target, self.gateway, True)

    def test_policy_rejects_default_in_private_table(self):
        self.after["routes"][-1]["dst"] = "default"
        with self.assertRaises(FixtureError):
            validate_policy(self.before, self.after, self.target, self.gateway, True)

    def test_policy_rejects_mutation_when_disabled(self):
        with self.assertRaises(FixtureError):
            validate_policy(self.before, self.after, self.target, self.gateway, False)

    def test_policy_preserves_an_unrelated_rule(self):
        self.after["rules"] = self.after["rules"][1:]
        with self.assertRaises(FixtureError):
            validate_policy(self.before, self.after, self.target, self.gateway, True)

    def peer_fixture(self):
        key = base64.b64encode(b"x" * 32).decode()
        raw = {"node_info": {"peer_id": 1, "config": "must-not-export-private-config"},
               "peer_routes": [{"route": {"peer_id": 3, "next_hop_peer_id": 3, "cost": 1},
                                "peer": {"peer_id": 3, "conns": [{"peer_id": 3,
                                    "is_closed": False, "secure_auth_level": 3,
                                    "noise_remote_static_pubkey": list(b"x" * 32),
                                    "tunnel": {"remote_addr": {"url": "tcp://10.119.37.20:19090"}}}]}}]}
        return raw, key

    def test_peer_view_verifies_target_and_does_not_export_config(self):
        raw, key = self.peer_fixture()
        view = path_view(raw, 3, key)
        self.assertTrue(view["direct_verified"])
        self.assertNotIn("must-not-export", canonical(view))
        self.assertNotIn(key, canonical(view))

    def test_peer_view_accepts_verbose_cli_pair_array(self):
        raw, key = self.peer_fixture()
        # `easytier-cli -v -o json peer` emits the pair array, not PeerListData.
        self.assertTrue(path_view(raw["peer_routes"], 3, key)["direct_verified"])

    def test_peer_cli_requests_verbose_identity_metadata(self):
        from types import SimpleNamespace
        captured = []
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as home:
            def command(role, argv, **kwargs):
                captured.append(argv)
                return subprocess.CompletedProcess(argv, 0, b"[]", b"")
            run = EasyTierRun.__new__(EasyTierRun)
            run.f = SimpleNamespace(command=command, root=Path(home),
                                    args=SimpleNamespace(cli_binary=Path("/fixture/easytier-cli")))
            self.assertEqual(run.cli("a", ["peer"]), [])
        self.assertIn("-v", captured[0])

    def test_peer_view_rejects_relay_as_target(self):
        raw, key = self.peer_fixture()
        raw["peer_routes"][0]["peer"]["conns"][0]["peer_id"] = 2
        self.assertFalse(path_view(raw, 3, key)["direct_verified"])

    def test_peer_view_rejects_wrong_key_and_unauthenticated_peer(self):
        raw, key = self.peer_fixture()
        self.assertFalse(path_view(raw, 3, base64.b64encode(b"y" * 32).decode())["direct_verified"])
        raw["peer_routes"][0]["peer"]["conns"][0]["secure_auth_level"] = 1
        self.assertFalse(path_view(raw, 3, key)["direct_verified"])

    def test_socket_parser_binds_exact_pid_and_destination(self):
        text = ('tcp ESTAB 0 0 10.119.37.10:42345 10.119.37.20:19090 users:(("core",pid=123,fd=4)) fwmark:0xe7000001\n'
                'tcp ESTAB 0 0 10.119.37.10:42346 10.119.37.1:19090 users:(("core",pid=123,fd=5))\n'
                'tcp ESTAB 0 0 10.119.37.10:42347 10.119.37.20:19090 users:(("core",pid=1234,fd=6)) fwmark:0xe7000001\n')
        rows = socket_rows(text, 123, "10.119.37.20")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mark"], int("e7000001", 16))

    def test_unconnected_udp_socket_is_correlated_by_local_port(self):
        conn = {"local": "udp://10.119.37.10:34567", "remote": "udp://10.119.37.20:19090",
                "resolved_remote": ""}
        row = {"protocol": "udp", "local": "0.0.0.0:34567", "remote": "0.0.0.0:*"}
        self.assertTrue(socket_matches_connection(row, conn))
        row["local"] = "0.0.0.0:19090"
        self.assertFalse(socket_matches_connection(row, conn))

    def test_config_has_only_owned_bootstrap_and_nonpublic_discovery(self):
        key = base64.b64encode(b"x" * 32).decode()
        text = make_node_config("a", "fixture-a", "10.2.3.10/24", "tcp://10.119.37.10:19090",
                                "tcp://10.119.37.1:19090", key, "fixture-network", "disposable-secret",
                                (key, key), "10.119.37.20=" + key)
        config = tomllib.loads(text)
        self.assertEqual(config["peer"], [{"uri": "tcp://10.119.37.1:19090", "peer_public_key": key}])
        self.assertTrue(config["secure_mode"]["enabled"])
        self.assertTrue(config["flags"]["no_tun"])
        self.assertFalse(config["flags"]["disable_p2p"])
        self.assertEqual(config["flags"]["gateway_fallback_targets"], "10.119.37.20=" + key)
        for field in ("stun_servers", "tcp_stun_servers", "stun_servers_v6", "exit_nodes"):
            self.assertEqual(config[field], [])

    def test_url_metadata_excludes_credentials_query_and_fragment(self):
        self.assertEqual(url_value({"url": "tcp://private-token@10.119.37.20:19090/?key=private-token#secret"}),
                         "tcp://10.119.37.20:19090")

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("openssl"), "Linux OpenSSL identity check")
    def test_owned_openssl_identity_has_valid_x25519_encodings(self):
        private, public = generate_identity()
        self.assertEqual(len(public_bytes(private)), 32)
        self.assertEqual(len(public_bytes(public)), 32)

    def _network_change_sample(self):
        from types import SimpleNamespace

        before = json.loads(canonical(self.before))
        unrelated = {"dst": "10.119.37.99", "type": "blackhole", "flags": []}
        for field in ("main", "routes"):
            before[field].append(unrelated)
        down = {"main": [unrelated], "routes": [unrelated], "rules": list(before["rules"])}
        stops, commands = [], []
        f = SimpleNamespace(initial={role: before for role in "abg"},
                            ns={role: role for role in "abg"},
                            ip={"b": self.target, "g": self.gateway},
                            args=SimpleNamespace(timeout=0),
                            command=lambda *args, **kwargs: commands.append(args),
                            stop=lambda proc, graceful=False: stops.append(proc))
        run = EasyTierRun.__new__(EasyTierRun)
        run.f, run.case = f, "network-change"
        run.out = {"network_change_control": {"before": before,
                                               "after_down": json.loads(canonical(down))}}
        run.procs = {role: role for role in "abg"}
        run.ids, run.keys = {"b": 123}, {"b": ("unused", "unused")}
        run.cli = lambda *args, **kwargs: []
        return run, before, down, stops, commands

    def test_network_change_uses_measured_kernel_down_state(self):
        from unittest.mock import patch

        run, before, down, stops, _ = self._network_change_sample()
        with patch.dict(globals(), routing_snapshot=lambda ns: down if ns == "a" else before):
            run.lifecycle()
        self.assertTrue(run.out["network-change_cleaned_before_namespace_delete"])
        self.assertTrue(run.out["stop_cleaned_before_namespace_delete"])
        self.assertEqual(stops, ["a", "b", "g"])

    def test_network_change_still_rejects_residual_marked_policy(self):
        from unittest.mock import patch

        run, before, down, stops, _ = self._network_change_sample()
        down["rules"].append(self.after["rules"][-1])
        with patch.dict(globals(), routing_snapshot=lambda ns: down if ns == "a" else before):
            with self.assertRaisesRegex(FixtureError, "native_lease_or_stream_survived"):
                run.lifecycle()
        self.assertFalse(stops)
        self.assertNotIn("network-change_cleaned_before_namespace_delete", run.out)

    def test_network_change_still_preserves_unrelated_routes(self):
        from unittest.mock import patch

        run, before, down, stops, _ = self._network_change_sample()
        down["main"].clear()
        down["routes"].clear()
        with patch.dict(globals(), routing_snapshot=lambda ns: down if ns == "a" else before):
            with self.assertRaisesRegex(FixtureError, "native_lease_or_stream_survived"):
                run.lifecycle()
        self.assertFalse(stops)

    def test_network_change_requires_authenticated_stream_closed(self):
        from unittest.mock import patch

        run, before, down, stops, _ = self._network_change_sample()
        with patch.dict(globals(), routing_snapshot=lambda ns: down if ns == "a" else before,
                        path_view=lambda *args: {"conns": [{"closed": False, "verified_expected_key": True}]}):
            with self.assertRaisesRegex(FixtureError, "native_lease_or_stream_survived"):
                run.lifecycle()
        self.assertFalse(stops)
        self.assertIn("peer_after_network-change", run.out)

    def test_network_change_calibrates_before_core_and_restores_exactly(self):
        from unittest.mock import Mock, patch

        run, before, down, _, commands = self._network_change_sample()
        after_up = json.loads(canonical(before))
        for field in ("main", "routes"):
            after_up[field] = [row for row in after_up[field] if row.get("dst") != "default"]
        with patch.dict(globals(), routing_snapshot=Mock(side_effect=[before, down, after_up, before])):
            run.calibrate_network_change()
        self.assertEqual(commands, [("a", ["ip", "link", "set", "eth0", "down"]),
                                    ("a", ["ip", "link", "set", "eth0", "up"]),
                                    ("a", ["ip", "route", "add", "default", "via", self.gateway, "dev", "eth0"])])
        self.assertFalse(run.out["network_change_control"]["native_easytier_executed"])
        self.assertEqual(run.out["network_change_control"]["restored_before_core_start"], before)

    def test_network_change_calibration_rejects_bad_restoration(self):
        from unittest.mock import Mock, patch

        run, before, down, _, _ = self._network_change_sample()
        with patch.dict(globals(), routing_snapshot=Mock(side_effect=[before, down, before, down])):
            with self.assertRaisesRegex(FixtureError, "main_routes_changed"):
                run.calibrate_network_change()

    def test_policy_rejects_main_route_mutation(self):
        self.after["main"] = [{"dst": "default", "gateway": "10.119.37.99"}]
        with self.assertRaises(FixtureError):
            validate_policy(self.before, self.after, self.target, self.gateway, True)


def parser():
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    result.add_argument("--self-test", action="store_true", help="run pure stdlib fixture tests without root/network writes")
    result.add_argument("--mode", choices=("check", "topology", "baseline", "candidate"), default="check",
                        help="check is read-only; topology runs sockets only; baseline/candidate run supplied binaries")
    result.add_argument("--transport", choices=("tcp", "udp", "both"), default="tcp")
    result.add_argument("--case", choices=("positive", "disabled", "no-allow", "wrong-key", "existing-32",
                                           "disconnect", "stop", "network-change", "all"), default="positive")
    result.add_argument("--binary", type=Path, help="already-built Linux easytier-core; this script never builds")
    result.add_argument("--cli-binary", type=Path, help="matching easytier-cli (default: sibling of --binary)")
    result.add_argument("--source-revision", default="unrecorded", help="parent-recorded exact source commit/tree identifier")
    result.add_argument("--source-root", type=Path, help="optional matching source tree for an independently collected source hash")
    result.add_argument("--timeout", type=float, default=90, help="maximum seconds for peer convergence per case")
    result.add_argument("--observe", type=float, default=15, help="negative/baseline stability observation in seconds")
    result.add_argument("--work-dir", type=Path, default=Path.cwd(), help="existing parent for a new 0700 private directory")
    result.add_argument("--evidence", type=Path, help="write sanitized JSON to a NEW file only (0600)")
    result.add_argument("--keep-private-logs", action="store_true", help="retain 0700 disposable keys/raw logs for private diagnosis")
    return result


def preflight(args):
    if sys.platform != "linux":
        return "Linux network namespaces are required; no Windows/macOS claim"
    if os.geteuid() != 0:
        return "run as root with CAP_SYS_ADMIN/CAP_NET_ADMIN/CAP_NET_RAW; no changes made"
    needed = ["ip", "tc", "ss", "sysctl"]
    if args.mode in ("baseline", "candidate"):
        needed.append("openssl")
    missing = [command for command in needed if not shutil.which(command)]
    if missing:
        return "missing tools: " + ",".join(missing) + "; no changes made"
    caps = next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                if line.startswith("CapEff:"))
    if any(not (int(caps, 16) & (1 << bit)) for bit in (12, 13, 21)):
        return "CAP_SYS_ADMIN/CAP_NET_ADMIN/CAP_NET_RAW are required; no changes made"
    require(args.work_dir.is_dir(), "work_directory_missing")
    require(1 <= args.timeout <= 300 and 1 <= args.observe <= 120, "invalid_time_bounds")
    if args.evidence:
        require(not os.path.lexists(args.evidence) and args.evidence.parent.is_dir(), "evidence_path_not_new")
    if args.mode == "baseline":
        require(args.case == "positive", "baseline_only_supports_positive_case")
    if args.mode in ("baseline", "candidate"):
        require(args.binary is not None, "binary_required")
        args.binary = args.binary.resolve()
        args.cli_binary = (args.cli_binary or args.binary.with_name("easytier-cli")).resolve()
        for path in (args.binary, args.cli_binary):
            require(path.is_file() and os.access(path, os.X_OK), "executable_missing")
    return None


def source_fingerprint(root):
    hashes = {}
    for folder in ("easytier/src", "easytier-core/src", "easytier-proto"):
        for path in sorted((root / folder).rglob("*")):
            if path.is_file() and not path.is_symlink() and path.suffix in (".rs", ".proto", ".toml"):
                hashes[str(path.relative_to(root))] = file_hash(path)
    for name in ("Cargo.toml", "Cargo.lock", "easytier/Cargo.toml", "easytier-core/Cargo.toml", "easytier-proto/Cargo.toml"):
        path = root / name
        if path.is_file():
            hashes[name] = file_hash(path)
    require(hashes, "source_root_has_no_expected_sources")
    return {"root": str(root), "files": len(hashes),
            "manifest_sha256": hashlib.sha256(canonical(hashes).encode()).hexdigest(),
            "note": "source-at-run hash; build provenance must be supplied by the caller"}


def signal_interrupted(signum, _frame):
    raise FixtureError("interrupted_signal_" + str(signum))


def main():
    args = parser().parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(FixtureUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal_interrupted)
    signal.signal(signal.SIGINT, signal_interrupted)
    if sys.platform == "linux":
        signal.signal(signal.SIGALRM, signal_interrupted)
    report = {"schema": "easytier.gateway-fallback.fixture.v1", "mode": args.mode,
              "transport": args.transport, "source_revision": args.source_revision,
              "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runs": []}
    report["platform"] = {"system": platform.system(), "release": platform.release(),
                          "machine": platform.machine(), "python": sys.version.split()[0],
                          "uid": getattr(os, "geteuid", lambda: None)()}
    report["fixture_sha256"] = globals().get("FIXTURE_SOURCE_SHA256") or file_hash(__file__)
    result = 1
    try:
        reason = preflight(args)
        if reason:
            report.update(status="skip", reason=reason)
            result = 77
        elif args.mode == "check":
            report.update(status="pass", note="read-only prerequisites; kernel topology not exercised")
            result = 0
        else:
            transports = ["tcp", "udp"] if args.transport == "both" else [args.transport]
            cases = [args.case] if args.case != "all" else ["positive", "disabled", "no-allow", "wrong-key",
                                                           "existing-32", "disconnect", "stop", "network-change"]
            if args.mode == "topology":
                plan = [(args.transport, "topology")]
            else:
                report["binaries"] = {"core": {"path": str(args.binary), "sha256": file_hash(args.binary)},
                                      "cli": {"path": str(args.cli_binary), "sha256": file_hash(args.cli_binary)}}
                if args.source_root:
                    report["source_fingerprint"] = source_fingerprint(args.source_root.resolve())
                plan = [(proto, case) for proto in transports for case in cases]
            report["requested_runs"] = [{"transport": proto, "case": case} for proto, case in plan]
            for proto, case in plan:
                item = {"case": case, "transport": proto, "native_easytier_executed": False}
                report["runs"].append(item)
                fixture = None
                signal.alarm(60 if args.mode == "topology" else int(2 * args.timeout + args.observe + 150))
                try:
                    fixture = PrivateFixture(args, item)
                    fixture.setup()
                    if args.mode == "topology":
                        topology_acceptance(fixture, transports)
                    else:
                        native_acceptance(fixture, proto, case)
                    item["status"] = "pass"
                except BaseException as error:
                    item["status"] = "fail"
                    item["error"] = str(error) if isinstance(error, FixtureError) else type(error).__name__
                finally:
                    signal.alarm(0)
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    signal.signal(signal.SIGINT, signal.SIG_IGN)
                    try:
                        if fixture and not fixture.cleanup():
                            item["status"] = "fail"
                    finally:
                        signal.signal(signal.SIGTERM, signal_interrupted)
                        signal.signal(signal.SIGINT, signal_interrupted)
                if item["status"] != "pass":
                    break
            report["unexecuted_runs"] = report["requested_runs"][len(report["runs"]):]
            passed = all(run["status"] == "pass" for run in report["runs"])
            report["status"] = "pass" if passed else "fail"
            result = 0 if passed else 1
    except BaseException as error:
        report.update(status="fail", error=str(error) if isinstance(error, FixtureError) else type(error).__name__)
    report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    content = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.evidence:
        # Do not overwrite a user file or follow a pre-existing symlink.
        try:
            fd = os.open(args.evidence, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(content)
        except OSError:
            report.update(status="fail", error="evidence_file_creation_failed")
            content = json.dumps(report, sort_keys=True, indent=2) + "\n"
            result = 1
    print(content, end="")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
