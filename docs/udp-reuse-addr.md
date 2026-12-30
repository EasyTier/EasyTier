# UDP listener address reuse on Linux

EasyTier binds UDP listeners exclusively by default. A local STUN client
can share a listener's source port if both applications set `SO_REUSEADDR`
before binding. To share only UDP port 11010, use the listener URL directly.

```sh
easytier-core -l 'udp://0.0.0.0:11010?reuse_addr=true' udp://0.0.0.0:11020
```

The same URLs work in the TOML `listeners` list. Port 11020 stays exclusive.
For all eligible listeners in one instance, use `--udp-reuse-addr` with
explicit listeners, set `ET_UDP_REUSE_ADDR=true`, or configure the flag in TOML.

```toml
listeners = ["udp://0.0.0.0:11010", "udp://0.0.0.0:11020?reuse_addr=false"]

[flags]
udp_reuse_addr = true
```

The URL option overrides the instance flag in either direction and is removed
from advertised addresses. Restart the instance to apply changes.

Only `udp://` listeners with a numeric IPv4 address and an explicit nonzero
port are eligible. When the flag is enabled, the CLI requires an explicit
listener and rejects shorthands like `-l udp` that would supply a default UDP
port. IPv6 listeners, including automatically generated ones, other protocols,
hole punching, NAT and port forwarding keep their existing bind settings.
This option leaves `SO_REUSEPORT` disabled.

**Traffic can reach another local socket.** For example, a STUN client bound
to a specific interface address can receive packets intended for a wildcard
listener until the client connects its UDP socket to the STUN server.
Use this option only with a trusted client that connects to its server.
Sharing a local port does not guarantee a reachable public NAT mapping.
