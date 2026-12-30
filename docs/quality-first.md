# Loss-aware routing

Enable `--quality-first true` on participating peers, including the peer center, when a fast direct link drops enough traffic to make a slower relay preferable. The equivalent TOML setting is

```toml
[flags]
quality_first = true
```

The option defaults to false. It enables cost-based forwarding on its own. With `p2p_only`, direct connections keep the normal probe schedule and routing policy.

## What the cost measures

Each connection observes up to 60 Ping/Pong attempts over 90 seconds. A matching Pong supplies a round-trip time. A liveness echo keeps the connection alive while the probe waits for a Pong until its original two-second deadline. Missing Pongs count as failed round trips. Transport retransmissions can hide packet loss and increase measured latency.

The cost adds a retry penalty of `2000 × p / (1 − p)` milliseconds to the smoothed round-trip time. The failure estimate `p` uses a one-sided 95% Wilson lower bound with a one percentage point allowance for isolated losses. Five consecutive failures or six seconds without a fresh measurement give the link the maximum cost of 30000. Peers that report only latency keep their latency cost.

## Switching paths

A usable first hop can stay in place until a challenger is more than 10% cheaper and at least 15 seconds have passed since the last switch. The hold ends immediately if the previous hop disappears, reaches the maximum cost or is no longer closer to the destination.

Quality mode probes idle connections at one-second intervals and refreshes peer-center costs every second under normal conditions. This increases control traffic with the number of direct links and the size of the peer map. Check the latency-first next hop in `easytier-cli route` as conditions change. The displayed latency still measures successful round trips.
