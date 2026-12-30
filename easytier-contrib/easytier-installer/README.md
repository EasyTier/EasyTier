# EasyTier Installer

Build with Rust 1.95 from the workspace root.

```sh
cargo build --release -p easytier-installer
./target/release/easytier-installer
```

Run in a terminal of at least 60×18. The installer requests administrator
rights before opening the full-screen interface. A 100×28 terminal shows
the action sidebar. Smaller screens move actions above the network list.

| Key | Action |
| --- | --- |
| Arrows, Tab, Shift+Tab | Select a row, option or panel |
| Enter, Esc | Open or accept, cancel or go back |
| n, a | Add a network, review pending changes |
| r, ? | Refresh live status, open help |
| q, Ctrl+C | Request exit or leave a running task |

Choose **Language / 语言** to save the interface language. `--lang zh-CN`
or `--lang en` overrides that preference for one invocation. Set `NO_COLOR`
to disable color.

## Install and manage networks

1. Choose **Install service** and confirm the directory.
   The default is `/opt/easytier` on Unix and `%ProgramFiles%\EasyTier` on
   Windows. The service name is `easytier-core`. Existing GUI services use
   separate names and remain untouched during a normal installation.
2. Select Release, Nightly, a pre-release, a tag, or a local zip/custom URL.
   Official packages require EasyTier 2.7.0 or later. Compare the proposed
   version and directory before confirming. A proxy supplies both the archive
   and its SHA256SUMS file, so choose one you trust. Only use trusted local
   archives. The installer runs their binaries as administrator.
3. Choose DHCP or static IPv4, enter a network name and secret, and leave
   initial peers blank or supply space-separated URLs. An empty peer list
   does not initiate connections to a public node. Advanced settings let
   you change listeners and advertise subnets. Add more networks before
   confirming, or start with an empty service or a config server.
4. Run the installer again to manage networks. A single service loads
   `config/*.toml`. Disabled networks live in `config-disabled/`.
   Press Enter on a row to edit, disable or remove it. Use **Advanced**
   to choose distinct TCP ports or client-only mode if listeners overlap.
5. Press **a** to review the final differences. Tab to **Apply changes**,
   then move off **Cancel** to confirm. All draft changes stay in memory
   until confirmation. Installing a new version and editing several networks
   in one batch needs only one restart. This briefly interrupts every network.
   Keep a separate route to the host if you might disable your SSH tunnel.

## Disconnects and recovery

Once **Running locally** appears, the executor owns the task. Leaving the
screen or losing SSH does not cancel it. Reopen the installer to follow the
task or choose **Run history** to inspect its result. Use PgUp/PgDn to read
the event log and End to follow new events. The normal terminal retains
a short summary after exit.

The installer validates the entire configuration before stopping a running
service and observes startup for six seconds. Service health and peer
connectivity are separate. If switching fails, the installer attempts to
restore the previous binaries, files and service. Inspect the retained
recovery directory if rollback fails. Power loss or killing the executor
can leave an unknown result. Check the host before retrying.

History is separate from the installation. See [section 11](INTERACTION_SPEC.md)
for platform paths and retention. Avoid concurrent manual edits during
maintenance. Discard and reload the draft if the files changed externally.

Each generated filename matches its instance UUID. Network secrets stay in
private configuration files. Keep the inline default comments if you want
to review default changes in later installer templates. Upgrades preserve
the existing TOML by default. The opt-in comparison uses the defaults shipped
with the installer, since core does not export a default schema for arbitrary
tags. It skips values changed by hand or missing their original baseline.

## Scripted use

```sh
easytier-installer install -y --network home --network-secret "$HOME_SECRET" \
  --network office --network-secret "$OFFICE_SECRET" --ipv4 10.1.2.3/24 \
  --peer tcp://192.0.2.10:11010 --listeners ""
easytier-installer status
easytier-installer update --channel nightly -y
easytier-installer uninstall -y
```

Explicit subcommands run synchronously outside the full-screen UI.
Each `--network` starts a new group. Shell arguments can be visible to other
processes. Prefer the interactive password prompt on shared machines.
Without a terminal, bare invocation prints help and exits with code 2.
Use `--help` for the other options. `--no-service` extracts files only.
Use a separate directory and service name to keep two installations.
`--takeover` authorizes replacement of the selected installation, including
migration of enabled or running install.sh networks. Check the target first.

Uninstall saves configurations under the administrator's home directory
by default. Use `--purge` to delete local configurations and tracked backups.
Earlier exports outside the installation directory remain intact.

## Platform notes

- Linux supports systemd and OpenRC. Other init systems support file-only
  installation. OpenWrt and MIPS are unsupported.
- On FreeBSD amd64, the public rc.d name is `easytier-core` and the shell
  variable is `easytier_core_enable`. Give additional networks distinct TCP
  listeners or select client-only mode.
- On macOS the system launch daemon is separate from the GUI. On Windows,
  in-use files are renamed before being queued for removal on restart.
- Current 2.7.x cores accept IPv4 proxy networks. IPv6 subnet input needs
  a core that supports it. Every proposed configuration is checked with
  the target core before the running service is stopped.

See the [interaction specification](INTERACTION_SPEC.md) for the Chinese
workflow, configuration example and acceptance matrix.

## Terminal regression test

On a disposable Linux systemd host, install Python 3.11+, pexpect and pyte.
Run the following as root with a trusted zip. The test uses a random service
name and directory, sends SIGHUP to the UI during the health check, verifies
the accepted task after reconnecting and uninstalls the test service.

```sh
python3 tests/pty_smoke.py /path/to/easytier-installer /path/to/easytier.zip
```
