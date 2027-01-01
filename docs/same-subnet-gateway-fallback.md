# Same-subnet gateway fallback (Linux)

Some access networks assign two clients addresses in the same IPv4 prefix while
not delivering frames directly between them. Their gateway may still forward
traffic between the clients. EasyTier normally follows the host's connected
route and can therefore use a relay even though a gateway path exists.

This optional fallback retries an ordinary direct TCP/UDP connection through a
locally discovered on-link gateway. It is **disabled by default**. It neither
changes the network's access policy nor guarantees that its gateway forwards
client-to-client traffic. Ask the network administrator when in doubt.

## Explicit local authorization

Use Secure Mode and configure the target's physical IPv4 address together with
its independently verified, stable Secure Mode public key:

```toml
[secure_mode]
enabled = true

[flags]
# Replace the value after '=' with the target's actual base64 public key.
gateway_fallback_targets = "192.168.20.3=TARGET_PUBLIC_KEY_BASE64"
```

The corresponding CLI option is `--gateway-fallback-targets`. Separate several
`IPv4=PUBLIC_KEY` entries with commas or ASCII whitespace. An empty value disables
the feature. The environment variable is `ET_GATEWAY_FALLBACK_TARGETS`. At most
64 entries and 8192 input bytes are accepted; duplicate IPs and malformed keys
are rejected. Only exact RFC1918 IPv4 addresses are accepted; this is not a CIDR
allowlist. Do not enable the feature merely on the strength of a remote peer's
advertised address.

The allowlist also pins Secure Mode connections to that physical IP to the
configured key. It does not waive network membership checks. The normal direct
connector still checks the expected peer ID. No automatic route change is
allowed for a different key, a public/shared server or an overlay address.

## Scope and lifecycle

- Normal direct connection attempts run first. Only a transport error or a
  transport-stage timeout can trigger a retry. Protocol and peer-authentication
  failures never trigger a route mutation. The retry uses the same numeric IP.
- Linux needs `iproute2` and `CAP_NET_ADMIN`. Other native platforms and portable
  hosts do not acquire a route. IPv6, FakeTCP, WebSocket, WireGuard and QUIC do not
  request this fallback.
- Selection requires an unambiguous Ethernet-like interface, same-prefix source
  and target, and an on-link gateway on that interface. Self, gateway,
  network/broadcast, public, multicast and overlay addresses are not targets.
  Existing target host routes, explicit socket marks and unexplained policy
  routing make the operation ineligible rather than being overwritten.
- A dedicated table holds one gateway `/32`; a destination-specific rule selects
  it only for a private mark applied to the fallback socket. The main/default/
  connected routes, neighbors, forwarding and firewall settings are unchanged.
  Ordinary unmarked applications do not borrow the temporary gateway path.
- The native runtime owns acquisition and cleanup independently of the dialing
  future. Failure and cancellation release the lease. An authenticated tunnel
  retains it until both stream halves have been dropped. Network/interface/
  gateway changes invalidate dependent streams and trigger native route cleanup.
  Pending readers and writers are woken; either half's next IO poll releases
  both transport halves and rejects further IO. If both halves are held forever
  without polling or dropping, transport reclamation waits for one of those
  actions; the wrapper does not run a detached cleanup task.
- Cleanup compares the installed objects before deletion and does not delete an
  external replacement. Process crashes or `SIGKILL` cannot guarantee cleanup;
  any orphaned rules remain narrowly mark-selected, not routes for ordinary
  unmarked traffic. Do not blindly flush routing tables to remove them.

## Reproducible validation

`script/test-same-subnet-gateway-fallback.py` creates only isolated Linux network
namespaces. It uses fresh identities and an owned relay, blocks direct Ethernet
frames in the failing direction, and allows the gateway's forwarding path. Run
its `--help` for the currently supported topology and acceptance modes.

The fixture must distinguish relay delivery from direct delivery and verify the
expected peer, exact application payload, route cleanup and unchanged unrelated
network state. A WSL run validates Linux behavior only; it does not validate the
Windows IP Helper or macOS routing backends, which are not implemented here.
