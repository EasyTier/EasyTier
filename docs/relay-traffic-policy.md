# Relay traffic accounting and limits on a shared node

When you run EasyTier as a public shared node, other networks (called
*foreign networks* below) use your node for hole punching and, when a direct
connection can't be made, for relaying their traffic. Relayed traffic costs
you bandwidth, so the node keeps separate traffic statistics for each foreign
network and lets you limit, throttle or ban networks that use too much.

Everything described here applies only to foreign networks. Traffic of the
network your node itself belongs to is never counted or limited by these
features.

## Units

All rates are in **bytes per second**, not bits. To convert from bandwidth,
divide by 8: 10 Mbps is 1,250,000 bytes per second. Traffic quotas are in
**MiB** (1 MiB = 1,048,576 bytes).

On the command line of `easytier-core` and in the config file, rates are
plain numbers. Only `easytier-cli` accepts suffixes (see
[Managing networks at runtime](#managing-networks-at-runtime)).

## What is measured

For each foreign network the node records:

- the total traffic it relayed for the network, in bytes and packets, and how
  much of that was data (the rest is control traffic such as routing and RPC);
- the traffic it dropped because of a limit or a ban;
- the current rate, averaged over the last 5 seconds, and the highest rate
  seen so far;
- the traffic relayed in the network's current quota period.

Traffic of the network that reaches your node through another shared node is
counted too, and the bans, quotas, manual limits and combined limit described
below apply to it as well.

The statistics live in memory only and start from zero when the node
restarts. A network is removed from the list once it is offline, is not
banned, has no manual limit, and has been idle for longer than its quota
period or one hour, whichever is longer.

## Startup options

| Option | Meaning |
|--------|---------|
| `--foreign-relay-bps-limit <bytes/s>` | Rate limit applied to **each** foreign network separately. Every network gets its own limit of this size. Default: no limit. This option existed before these features. |
| `--foreign-relay-total-bps-limit <bytes/s>` | Rate limit for **all** foreign networks **combined**. `0` (the default) means no limit. |
| `--foreign-network-traffic-quota-mb <MiB>` | How much traffic each foreign network may relay per quota period. `0` (the default) means no quota. |
| `--foreign-network-quota-period-secs <seconds>` | Length of the quota period. Default: `86400` (one day). |
| `--foreign-network-quota-exceeded-bps <bytes/s>` | What happens when a network uses up its quota. A non-zero value throttles the network to this rate until its period ends. `0` (the default) disconnects the network and bans it until its period ends. |
| `--relay-network-blacklist <names>` | Networks that are never served. Separate names with spaces or commas. `*` matches any sequence of characters and `?` matches one character; matching is case-sensitive. Example: `bad-net,abuse*`. |

Each option can also be set in the `[flags]` section of the config file,
using the option name with underscores, for example:

```toml
[flags]
foreign_relay_total_bps_limit = "6250000"
foreign_relay_bps_limit = "196608"
```

### How the limits work together

Every limit is enforced at the same time, so the strictest one decides. A
data packet that the node relays between two peers of a foreign network
passes these checks in order:

1. the per-network limit from `--foreign-relay-bps-limit`;
2. the network's manual limit or quota throttle, if it has one;
3. the combined limit from `--foreign-relay-total-bps-limit`.

A packet dropped by one of the network's own limits (steps 1 and 2) never
reaches step 3, so a network that is over its own limit doesn't use up the
combined budget that the other networks share. Traffic arriving from another
shared node skips step 1 and goes through steps 2 and 3.

Two details differ between the old and the new limits:

- `--foreign-relay-bps-limit` counts only the payload of each packet, and it
  is applied both when the node receives the network's traffic and when it
  forwards it.
- The new limits (manual limit, quota throttle and combined limit) count the
  whole packet, including EasyTier's own header, and are applied when the
  node forwards the traffic.

Rate limits only ever drop **data** packets. Control packets are always
forwarded, though they are still counted, so a limited network stays
connected and manageable. Quotas count both data and control traffic.

Each limit allows a burst of up to one second's worth of traffic. Any limit
below 8,196 bytes per second behaves as 8,196 bytes per second.

### Quota periods

Each network has its own quota period. It starts when the node first sees the
network, not at a fixed time of day, and a new period begins every
`--foreign-network-quota-period-secs` after that. When a new period starts,
the network's period traffic goes back to zero and any throttle or ban caused
by the quota is lifted.

The quota is checked on every relayed packet. The packet that reaches the
quota is still forwarded, and the throttle or ban applies from the next one,
so a network can't go over its quota by more than the packets already being
forwarded at that moment. The peers of a banned network are disconnected
within a second.

### Choosing values

The combined limit is first come, first served: on its own, a few busy
networks can take all of it and leave nothing for the rest. Set
`--foreign-relay-bps-limit` as well, so that no single network can use more
than a small share of the combined limit.

For example, on a server with 100 Mbps of bandwidth where you want to keep
50 Mbps for yourself, you could allow foreign networks 50 Mbps in total and
each network about 1.5 Mbps:

```sh
easytier-core ... \
  --foreign-relay-total-bps-limit 6250000 \
  --foreign-relay-bps-limit 196608
```

To also give each network 20 GiB per day and slow it down to 256 KiB per
second once it has used that much:

```sh
easytier-core ... \
  --foreign-network-traffic-quota-mb 20480 \
  --foreign-network-quota-exceeded-bps 262144
```

## Managing networks at runtime

Use `easytier-cli relay-traffic` (or its short form `easytier-cli relay`).
Add `-p <host:port>` if your node's RPC portal doesn't use the default
address.

```sh
# Show online and banned networks, busiest first
easytier-cli relay-traffic

# Also show networks that are currently offline
easytier-cli relay-traffic list --all

# The same information as JSON, for scripts and monitoring
easytier-cli -o json relay-traffic

# Limit one network to 2 MiB per second (0 removes the limit)
easytier-cli relay-traffic limit <network> 2M

# Remove that network's manual limit
easytier-cli relay-traffic unlimit <network>

# Disconnect a network and refuse its connections for 12 hours
easytier-cli relay-traffic ban <network> -d 12h -r "excessive traffic"

# Lift a ban
easytier-cli relay-traffic unban <network>

# Reset the statistics of one network, or of all networks if no name is given
easytier-cli relay-traffic reset [network]

# Change the combined limit to 6 MiB per second (0 removes it)
easytier-cli relay-traffic total-limit 6M

# Go back to the combined limit from the startup options or config file
easytier-cli relay-traffic total-limit config
```

Rates in `limit` and `total-limit` accept the suffixes `K`, `M` and `G`,
which mean multiples of 1,024 (so `2M` is 2,097,152 bytes per second).
Decimals such as `1.5M` are allowed. Durations in `ban -d` accept `s`, `m`,
`h` and `d`; a plain number means seconds. Without `-d`, the ban lasts until
you lift it.

The two lines above the table show the node-wide settings:

```
quota: 20 GiB per 86400s, then throttle to 256 KiB/s, global per-network limit 192 KiB/s
total relay: 3.1 MiB/s of 5.96 MiB/s, dropped by total limit: 120 MiB
```

The second line is the combined rate of all foreign networks right now, the
combined limit currently in force, and how much traffic the combined limit
has dropped. It says `runtime override` when the limit was changed with
`total-limit`.

### Things to keep in mind

- A ban disconnects every connection the network has to your node, and new
  connections from it are refused during the handshake. While it is banned,
  all of its traffic is dropped.
- `reset` sets the network's statistics back to zero, starts a new quota
  period and lifts any throttle or ban caused by the quota. It doesn't remove
  manual limits or manual bans.
- To end a ban caused by the quota early, use `reset`, not `unban`. `unban`
  doesn't clear the traffic already used in the period, so the quota bans
  the network again within a second.
- Manual limits, manual bans and `total-limit` changes are kept in memory
  only and are lost when the node restarts. Use the startup options or the
  config file for settings that should last, and `--relay-network-blacklist`
  for permanent bans.
- Packets that `--foreign-relay-bps-limit` drops while the node is receiving
  them are not included in the `dropped` column. Packets dropped while
  forwarding are.

## Management API

The commands above use the `api.instance.ForeignNetworkTrafficRpc` service.
Its messages are defined in `easytier-proto/proto/api_instance.proto`.
