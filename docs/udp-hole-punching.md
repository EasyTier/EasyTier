# UDP hole punching on networks with multiple Internet uplinks

Campus and multi-WAN networks can route UDP traffic through different Internet
uplinks depending on its destination. If peers stay on a relay, check whether
the UDP STUN servers see the public IPv4 address used to reach the other peer.
EasyTier tries port prediction from the hard symmetric NAT side when the peer
has a cone or unknown NAT type and provides an IPv4 listener. It groups nearby
ports sampled on the same public IPv4 address and probes up to 16 ports above
the highest port in each selected group. If prediction fails, EasyTier continues
with random hole punching.

1. On the node with multiple uplinks, choose a UDP STUN server reached through
   the uplink that this node uses to reach its peer. The server's ISP can help
   you choose a candidate.
2. Put the new server among the first two entries in `stun_servers` and keep the
   default UDP entries. Each NAT detection round uses the first two entries and
   randomly selects one more from the rest when available.
3. Restart the node with `--console-log-level debug` added to its
   `easytier-core` arguments. In the `finish udp nat type detect` log, look up
   a response from the chosen server where `recv_from_addr` matches
   `stun_server_addr` in both IP and port. Compare only the IPv4 address in
   `mapped_socket_addr` with the public IP of the target uplink, or with the
   source IP the peer sees on UDP packets from this node. If the IP addresses
   differ, try another STUN server.
4. Run `easytier-cli --no-trunc peer`. A direct UDP connection shows `p2p` under `cost`
   and `udp` under `tunnel`. The `sampled hard symmetric UDP port windows`
   log lists candidate port ranges. For example, `(192.0.2.1, 3000, 16)` means
   ports 3001 through 3016 on that IP. An empty list means no range was found. The
   `sampled hard symmetric UDP punch connected` log confirms a prediction hit.

In the [TOML example](#stun-configuration-example), replace `stun.example.net:3478`
with the UDP STUN server for your uplink. Set all three lists at the top level.
With a custom `stun_servers` list, IPv4 TCP reuses that list if you omit
`tcp_stun_servers`, and the IPv6 UDP list is empty if you omit `stun_servers_v6`.
The example keeps the default IPv4 TCP and IPv6 UDP servers. EasyTier leaves
the IPv6 TCP list empty with this configuration.

## 多出口网络的 UDP 打洞

校园网或多 WAN 网络可能按目标地址选择不同的 UDP 出口。如果两端一直走中继，
先检查 UDP STUN 能否看到节点访问对端时使用的公网 IPv4。本端是硬对称 NAT、对端是锥形 NAT
或类型未知，并且对端提供 IPv4 监听地址时，EasyTier 会把同一公网 IPv4 上相近的端口样本分组，
从选中组的最高端口往上探测，最多试 16 个端口。
预测失败后继续随机打洞。

1. 在多出口节点上选一个经目标出口访问的 UDP STUN。可以按运营商选出候选服务器。
2. 把新服务器放在 `stun_servers` 的前两项，保留原有的默认条目。
   每轮 NAT 探测会使用前两项，再从剩余条目中随机抽一项。
3. 在 `easytier-core` 的启动参数中加入 `--console-log-level debug` 后重启节点。
   在 `finish udp nat type detect` 日志中找到所选服务器的响应，选取 `recv_from_addr`
   与 `stun_server_addr` 的 IP 和端口都相同的记录。比较 `mapped_socket_addr` 中的 IPv4
   和目标出口的公网 IP，也可以用对端收到本节点 UDP 包时看到的源 IP 核对。如果 IP 不同，换一个 STUN 服务器再试。
4. 运行 `easytier-cli --no-trunc peer`。目标节点的 `cost` 为 `p2p`，且 `tunnel` 包含 `udp`，表示已建立 UDP 直连。
   `sampled hard symmetric UDP port windows` 日志列出候选端口范围。例如，`(192.0.2.1, 3000, 16)`
   表示探测该 IP 的 3001 到 3016 端口。列表为空表示没有找到候选范围。
   `sampled hard symmetric UDP punch connected` 表示预测打洞成功。

将下方示例放在 TOML 顶层，把 `stun.example.net:3478` 换成选好的服务器。
自定义 `stun_servers` 后，如果省略 `tcp_stun_servers`，IPv4 TCP 会沿用这份列表；
如果省略 `stun_servers_v6`，IPv6 UDP 列表就会为空。
示例保留了 IPv4 TCP 和 IPv6 UDP 的默认服务器。在这份配置下，IPv6 TCP 列表为空。

## STUN configuration example

```toml
stun_servers = [
    "stun.example.net:3478",
    "txt:stun.easytier.cn",
    "stun.miwifi.com",
    "stun.chat.bilibili.com",
    "stun.hitv.com",
]
tcp_stun_servers = [
    "txt:stun-tcp.easytier.cn",
    "stun.hot-chilli.net",
    "stun.fitauto.ru",
    "fwa.lifesizecloud.com",
    "global.turn.twilio.com",
    "turn.cloudflare.com",
    "stun.voip.blackberry.com",
    "stun.radiojar.com",
]
stun_servers_v6 = ["txt:stun-v6.easytier.cn"]
```
