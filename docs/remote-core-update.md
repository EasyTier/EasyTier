# Updating cores from the web console

The web console can update a connected `easytier-core` to the latest official
release. There are two ways to get the release onto the device:

- **Device downloads it.** The device downloads the release from GitHub.
- **Console delivers it.** `easytier-web` downloads the release from GitHub and
  sends it to the device over the existing config-server connection. The device
  needs no other network access.

In both cases the core installs the release itself and restarts.

## Enabling it

Updates are off by default. The owner of a device turns them on when starting
`easytier-core`, with `--remote-update` or the environment variable
`ET_REMOTE_UPDATE`:

| Value | Device downloads | Console delivers |
| --- | --- | --- |
| `disabled` (default) | no | no |
| `download` | yes | no |
| `full` | yes | yes |

The setting is part of the command line, so the config server cannot change it.

### What the owner agrees to

The connection to the config server is encrypted if both sides support it, but
the server is not authenticated. Releases are not signed. This leads to
different risks:

- With `download`, the config server chooses only a version number. The core
  builds the GitHub address itself, uses HTTPS and refuses any version that is
  not newer than its own. A hostile config server can at worst move the device
  to a newer official release.
- With `full`, the config server supplies both the package and its SHA-256
  digest. The digest catches transfer errors, not forgery. Whoever controls or
  impersonates the config server can run any program with the privileges of the
  core.

Signed releases would remove this difference. The signature could then be
checked in `remote_update::package`, for both sources.

## When a device cannot be updated

The core reports in every heartbeat what it accepts, or what prevents an update:

| Blocker | Reason |
| --- | --- |
| `DISABLED` | `--remote-update` is not set. |
| `IN_CONTAINER` | The program belongs to a container image. Update the image instead. |
| `NO_RELEASE` | No release package exists for this target. |
| `INSTALL_DIR_NOT_WRITABLE` | The core cannot write next to its own program. |
| `FILE_CAPABILITIES` | The program has file capabilities (`setcap`), which a new file would lack. |
| `SERVICE_NO_RESTART` | The Windows service is not set to restart after a failure. |
| `CONFIG_FROM_STDIN` | The configuration came from standard input and cannot be read again. |

A core without this feature reports nothing. It has to be updated by hand once.
Cores embedded in the GUI, the mobile apps and the FFI library do not take part.

## How an update works

```text
console          easytier-web                         easytier-core
   | POST update      |                                     |
   |----------------->| look up release on GitHub           |
   |                  | [deliver] download the package      |
   |                  | UpdateRpc.StartUpdate               |
   |                  |------------------------------------>|
   |                  |          [download] fetch from GitHub
   |                  | [deliver] GetUpdateChunk (repeated) |
   |                  |<------------------------------------|
   |                  |        verify, extract, check, install, restart
   |                  | heartbeat with a new runtime id     |
   |                  |<------------------------------------|
   | GET update       |                                     |
   |----------------->| succeeded                           |
```

`UpdateRpc` is served only on config-server sessions, never on the local RPC
portal, which does not authenticate its callers.

**Transfer.** The core pulls a delivered package in chunks of 16 KiB. RPC
packets over UDP are not retransmitted, so a chunk is requested again if it does
not arrive. Pulling continues after a reconnect. The server hands out chunks
only to the authorized session of the device that is being updated.

**Install.** The package is extracted into a directory next to the program. Before
anything is replaced, the new program has to report the expected version and to
accept the current command line. This catches wrong architectures and removed
options. The core, `easytier-cli` if it is installed alongside, and on Windows
the bundled libraries are then replaced. If one file fails, all are restored.
Owner and mode are kept. `easytier-web` is never touched.

**Restart.**

| Environment | Restart |
| --- | --- |
| Unix | The process replaces itself with `exec`, and keeps its process id. |
| Windows service | The service reports a failure, and the service manager restarts it. |
| Windows program | The old process starts the new one, waits for it and passes on its exit code. |

**Result.** The server considers an update successful once the device sends a
heartbeat with a new runtime id and the expected version. It gives up on a device
that stays away for three minutes. Progress is kept in memory only.

## Going back

The replaced files stay next to the new ones as `<file>.<old version>.bak`, for
example `easytier-core.2.7.2.bak`. Only the last version is kept. There is no
automatic way back from a release that starts but does not work as expected: stop
the core, rename the backup and start it again.

## REST API

All endpoints require a login.

| Request | Purpose |
| --- | --- |
| `GET /api/v1/releases/latest` | `{"version", "page_url"}` of the latest release, cached for ten minutes. |
| `POST /api/v1/machines/{machine-id}/update` | Starts an update: `{"version": "2.8.0", "mode": "download"}`, or `"deliver"`. |
| `GET /api/v1/machines/{machine-id}/update` | `{"update": …}` with `stage`, `received_bytes`, `total_bytes` and `error`, or `null`. |

`stage` is one of `preparing`, `downloading`, `installing`, `restarting`,
`succeeded` and `failed`.
