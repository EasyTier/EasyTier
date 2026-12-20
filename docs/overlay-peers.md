# Overlay peers

Two devices behind NAT can join a network with the same network name and
secret, even without an initial peer. A client-side DERP adapter discovers
other members and carries EasyTier packets until a better path is available.
Manual initial peers and direct connections can coexist with this path.

## Rolling upgrades

Keep the adapter disabled until every peer in the OSPF graph supports
overlay peers. Older peers can elect the overlay with the lowest PeerId as
PeerCenter even though it provides no PeerCenter service. They also give
`disable_relay_data` and `avoid_relay_data` the same routing cost.

Before downgrading a peer or adding an older peer, stop all overlay adapters
and wait until OSPF has withdrawn every overlay adjacency across the graph.

## Using DERP

On each device enter the same network name and a strong, randomly generated
network secret. Pass a `derp://host[:port]` URI through `--peers`, or pass
`--derp-map` with an HTTP(S) URL or a local DERP map JSON file. The latter may
use the Tailscale-operated `https://tailcat.dev/derpmap.json`. Before using
that hosted map, read the Tailcat usage information at
`https://tailscale.com/tailcat` and `https://tailscale.com/blog/tailcat`.
Tailcat does not require a Tailscale account or control-plane authorization,
and access uses a shared Tailcat address and public keys. Its hosted DERP is
only a relay fallback when direct connectivity fails, is bandwidth-limited,
available in few regions, and retains metadata logs, so it is unsuitable for
privacy or high-throughput use. Users needing higher throughput, privacy, or
control should run their own DERP service.

DERP peers require secure mode. Explicitly disabling secure mode or using a
temporary credential prevents startup. The secret must contain at least 16
UTF-8 bytes and two character classes among lowercase, uppercase, numbers and
other characters. Discovery addresses are derived from this secret. A
predictable secret can be guessed offline.

The CLI reads a DERP map once during startup and adds every usable node as an
initial `derp://` peer. The map is not refreshed after startup. Each node uses
the first resolved socket address. A public relay can observe client addresses
and traffic timing.

Changing keys, network identity or encryption while using DERP requires a
restart. When a TOML file contains a DERP peer, supply its network secret in
the file.

## Routing model

Each enabled Core instance owns one local `DerpPeer` for its DERP adapter.
This is an `OverlayPeer` with its own runtime PeerId and Noise key pair.
An in-process Ring connects it to its owner. Each node runs OSPF and learns
the same graph from its neighbors. Each computes its own next hops.

```mermaid
flowchart TB
    subgraph ACore[Core A]
        A["A · IP endpoint"] <-->|Ring| DA["DA · DerpPeer"]
    end
    subgraph BCore[Core B]
        B["B · IP endpoint"] <-->|Ring| DB["DB · DerpPeer"]
    end
    subgraph CCore[Core C]
        C["C · IP endpoint"] <-->|Ring| DC["DC · DerpPeer"]
    end
    A <-->|physical| B
    B <-->|physical| C
    DA <-->|DERP tunnel| DB
    DB <-->|DERP tunnel| DC
    DA <-->|DERP tunnel| DC
```

The server transports the three bottom edges. Each edge requires a working
bidirectional tunnel and successful EasyTier admission. Sharing a server
alone establishes no adjacency. A topology view may group logical peers by
relay while preserving every routing identity and the actual adjacencies.

Before A connects directly to C, its `PeerMap` contains DA and any physical
neighbors such as B. DA's `PeerMap` contains A and its admitted neighbors
DB and DC. A can reach C through DA and DC while continuing to attempt a
direct connection to C. The usual next-hop policy can prefer A → B → C
because overlay peers advertise `avoid_relay_data`. The ordinary direct
send path applies when A connects to C. The main sender never needs to
classify a tunnel by adapter protocol.

## Ownership and admission

`peers::overlay` constructs a dedicated `PeerMap`, `PeerRoute`,
`PeerRpcManager`, `PeerSessionStore`, `RelayPeerMap` and packet receiver.
Its `RouteInterface` lists live neighbors including the Ring. It uses the
owner's route cost source. It has no TUN, virtual address, public IPv6
assignment, foreign-network service, hole punching or PeerCenter election.
The owner keeps its normal IP, RPC, hole punching and end-to-end sessions.

`connectivity::derp` owns discovery, relay authentication, region selection,
reconnection, multiplexing and datagram framing. The adapter receives a
limited `OverlayIngress` handle. It offers a `Tunnel` and the initiator or
responder role. Only the overlay constructs `PeerConn`, runs the same-network
Noise handshake and submits the connection to `PeerMap`. The map creates
`Peer` on first admission and binds additional connections to that identity.
Closing a connection removes only that connection. OSPF stops advertising a
neighbor when its last live connection disappears. Empty peers are reclaimed.
Each configured DERP URL uses one resolved socket address. A single DERP
domain resolving to multiple addresses is not maintained as parallel
connections.

Only the selected region runs discovery. Other regions remain connected
while they have active links or pending offers. The adapter limits these
reservations across regions to 64 members and four concurrent handshakes.

An MQTT transport or an SSH channel carrying framed packets can use the same
contract with its own logical node. An SSH address exchange can instead feed
candidate endpoints to the ordinary connector. Discovery alone creates no
route and cannot guarantee reachability through NAT.

## Forwarding and lifecycle

Forwarders preserve the original sender, destination and end-to-end session.
The existing hop limit includes Ring hops. The instance receive budget applies
once at external ingress. A local Ring adds no second charge. `p2p_only`
blocks locally originated relayed data while allowing route and connection
control traffic. `disable_relay_data` blocks third-party transit through the
owner and its overlay while permitting delivery to the owner and its local
attached clients. Route preferences alone cannot enforce either restriction.

The instance starts its main peer first. The overlay prepares its routing and
packet tasks, connects the Ring and then starts discovery. Failed startup
releases partial state. A disconnected Ring reconnects under the same
identity. A region change preserves live sessions on other relays. A failed
relay only removes its own tunnels. On disable or instance shutdown the
overlay stops admission, attempts to withdraw adjacencies while tunnels are
still usable, closes the adapter and Ring and joins its tasks before the
main peer stops.

## Acceptance criteria

1. Use a `MockOverlayAdapter` and three real peer managers. Inspect all six
   route views, the two distinct local identities and the live neighbor sets.
   Reject a wrong network or failed handshake without publishing an edge.
2. Send payloads and check actual forwarding counters and receipt. Exercise
   overlay-only paths, a physical detour, direct takeover and loss, Ring
   repair, relay restrictions, receive budgets and shutdown with work pending.
3. Run the DERP adapter against controlled relays. Verify discovery without
   initial peers, authenticated delivery, reconnection, cross-region merging,
   and teardown. Public relay availability is outside the offline test suite.
4. Check CLI, stored configuration and GUI round trips, default-off behavior,
   coexistence with manual peers, runtime enable and disable, and the visible
   distinction between a routing peer and an addressable device.
