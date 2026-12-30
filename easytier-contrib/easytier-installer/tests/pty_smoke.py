"""Exercise the real installer as root on an isolated systemd test host.

Requires Python 3.11+, pexpect, pyte, and a trusted EasyTier zip.
Run with: python3 tests/pty_smoke.py /path/to/installer /path/to/package.zip
"""

import io
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time
import tomllib

import pexpect
import pyte

ENTER, DOWN, UP, TAB, ESC = "\r", "\033[B", "\033[A", "\t", "\033"
BINARY, PACKAGE = map(Path, sys.argv[1:])
SERVICE = "et-test-" + secrets.token_hex(5)
ROOT = Path("/opt") / SERVICE
RUNS = Path("/var/lib/easytier-installer/runs")
SECRET = secrets.token_hex(12)
ARGS = ["--lang", "en", "--service-name", SERVICE, "--install-dir", str(ROOT)]


class Screen:
    def __init__(self):
        self.process = pexpect.spawn(
            str(BINARY.resolve()),
            ARGS,
            dimensions=(30, 100),
            encoding="utf8",
            env=dict(os.environ, TERM="xterm-256color", NO_COLOR="1"),
        )
        self.output = io.StringIO()
        self.process.logfile_read = self.output
        self.screen = pyte.Screen(100, 30)
        self.stream = pyte.Stream(self.screen)

    def wait(self, text):
        end = time.monotonic() + 35
        while time.monotonic() < end:
            try:
                data = self.process.read_nonblocking(65536, timeout=0.2)
            except pexpect.TIMEOUT:
                continue
            self.stream.feed(data)
            if any(text in row for row in self.screen.display):
                print(text, flush=True)
                return
        raise AssertionError(f"Did not reach {text!r}")

    def send(self, *keys):
        for key in keys:
            self.process.send(key)

    def quit(self):
        self.send("q")
        self.process.expect(pexpect.EOF)
        self.process.close()
        assert self.process.exitstatus == 0
        assert SECRET not in self.output.getvalue()
        assert "\033[?1049l" in self.output.getvalue()


def run():
    assert os.getuid() == 0 and not ROOT.exists() and PACKAGE.is_file()
    cli = subprocess.run([BINARY, *ARGS], stdin=subprocess.DEVNULL, capture_output=True)
    assert cli.returncode == 2 and b"Examples" in cli.stdout
    assert b"\033[?1049h" not in cli.stdout + cli.stderr

    ui = Screen()
    ui.wait("Install service")
    ui.send(ENTER, ENTER, DOWN, DOWN, DOWN, DOWN, ENTER)
    ui.wait("Local zip")
    ui.send(str(PACKAGE.resolve()), ENTER)
    ui.wait("Use this version")
    ui.send(DOWN, ENTER, ENTER)
    ui.wait("IPv4 mode")
    ui.send(ENTER, ENTER, "lab-q", ENTER, ENTER, SECRET, ENTER)
    ui.wait("Confirm network")
    ui.send(SECRET, ENTER, ENTER, ENTER, ENTER)
    ui.wait("Staged in memory")
    ui.send("\x03")
    ui.wait("Discard and quit")
    ui.send(ESC)
    ui.wait("Add network")
    ui.send("a", TAB, TAB, ENTER)
    ui.wait("> Cancel")
    assert not ROOT.exists()
    ui.send(DOWN, ENTER)
    ui.wait("Health checks")
    ui.send(ENTER, ESC)
    ui.wait("Keep watching")
    ui.send(ESC)
    ui.process.kill(signal.SIGHUP)
    ui.process.close(force=True)
    assert SECRET not in ui.output.getvalue()

    observer = Screen()
    observer.wait("Completed")
    observer.quit()
    records = [
        json.loads(f.read_text())
        for f in RUNS.glob("*/status.json")
        if SERVICE in f.read_text()
    ]
    assert len(records) == 1 and records[0]["state"] == "job_success"
    assert SECRET not in str(records)
    assert sum(e["key"] == "job_start" for e in records[0]["events"]) == 1
    subprocess.run(["systemctl", "is-active", SERVICE], check=True)
    (network,) = (ROOT / "config").glob("*.toml")
    config = tomllib.loads(network.read_text())
    assert network.stem == config["instance_id"] and not config.get("peer")
    assert config["network_identity"]["network_secret"] == SECRET
    assert len(config["flags"]) == 45

    ui = Screen()
    ui.wait("Manage networks")
    ui.send(UP, UP, ENTER, DOWN, ENTER, DOWN, ENTER)
    ui.wait("cannot be undone")
    ui.send(DOWN, ENTER)
    ui.wait("Completed")
    ui.quit()
    assert not network.exists() and not (ROOT / "installer.toml").exists()


if __name__ == "__main__":
    run()
