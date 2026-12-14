# 共享节点：按网络统计与限制中转流量

作为公共共享节点（public server）为其他网络提供打洞与中转服务时，
节点会对每个接入的外部网络（foreign network）单独统计中转流量，
并支持限速、封禁与自动配额。

## 统计内容

每个外部网络记录：

- 累计中转流量（数据 + 控制）与包数、其中的数据流量；
- 被策略丢弃的流量（限速 / 封禁 / `foreign_relay_bps_limit`）；
- 最近 5 秒平均速率与峰值速率；
- 当前配额周期内已用流量。

统计在进程内存中保存，节点重启后清零；离线且无手动设置的网络在空闲一段时间后会被清理。

## 启动参数

| 参数 | 说明 |
|------|------|
| `--foreign-network-traffic-quota-mb <N>` | 每个外部网络每个周期允许中转的流量（MiB），0 表示不限制 |
| `--foreign-network-quota-period-secs <S>` | 配额周期，默认 86400（一天） |
| `--foreign-network-quota-exceeded-bps <B>` | 超出配额后限速到 B 字节/秒，直到周期结束；为 0 时直接断开并封禁到周期结束 |
| `--relay-network-blacklist <列表>` | 永远拒绝接入的网络名，逗号或空格分隔，支持通配符 |
| `--foreign-relay-total-bps-limit <B>` | **所有外部网络加起来**的中转速率上限（字节/秒），0 表示不限制 |

原有的 `--foreign-relay-bps-limit` 仍然生效，它对**每个网络分别**限速（每个网络各有一个独立的桶）。
`--foreign-relay-total-bps-limit` 则是所有外部网络**共用一个桶**，用来保证中转总共不超过服务器带宽的某个份额。

所有限制同时生效，一个包要依次通过：原有的按网络限速 → 手动 / 配额限速 → 总量限速。
被网络自身限制丢弃的包不会消耗总量额度，避免一个超限网络拖累其他网络。
总量限速和按网络限速一样只作用于数据包，按整个包长度计算；本地自己网络的流量不受影响。

总量限速是"先到先得"的：单靠它，一个大流量网络可以占满整个额度。
建议同时设置 `--foreign-relay-bps-limit`，让每个网络都只能用到总额度的一小部分。

示例：服务器 100 Mbps，给中转最多留 50 Mbps（≈ 6 MiB/s），单个网络最多 192 KiB/s：

```sh
easytier-core ... \
  --foreign-relay-total-bps-limit 6250000 \
  --foreign-relay-bps-limit 196608
```

示例：每个网络每天 20 GiB，超出后限速到 256 KiB/s：

```sh
easytier-core --network-name pub --network-secret xxx -l tcp://0.0.0.0:11010 \
  --foreign-network-traffic-quota-mb 20480 \
  --foreign-network-quota-exceeded-bps 262144
```

这些参数同样可以写在配置文件的 `[flags]` 中。

## 运行时管理（easytier-cli）

```sh
easytier-cli relay-traffic                 # 查看在线网络的流量（别名：relay）
easytier-cli relay-traffic list --all      # 包括已离线的网络
easytier-cli -o json relay-traffic         # JSON 输出，便于脚本 / 监控采集
easytier-cli relay-traffic limit <网络名> 2M     # 限速 2 MiB/s，支持 K/M/G 后缀，0 取消
easytier-cli relay-traffic unlimit <网络名>      # 取消手动限速
easytier-cli relay-traffic ban <网络名> -d 12h -r "流量滥用"  # 断开并禁止连接，-d 省略则永久
easytier-cli relay-traffic unban <网络名>
easytier-cli relay-traffic reset [网络名]        # 清零统计（并解除配额造成的限制）
easytier-cli relay-traffic total-limit 6M        # 临时修改总量上限为 6 MiB/s，0 取消总量限制
easytier-cli relay-traffic total-limit config    # 恢复为启动参数 / 配置文件中的值
```

`relay-traffic` 列表顶部的 `total relay:` 一行显示所有外部网络当前的总速率、生效中的总量上限，
以及因总量上限被丢弃的流量。`total-limit` 的运行时修改在重启后失效，长期设置请用启动参数或配置文件。

说明：

- 限速只作用于数据包；路由、RPC 等控制包始终放行（但计入统计），保证网络可管理。
- 封禁会立即断开该网络在本节点上的所有连接，并在握手阶段拒绝其重连；封禁期间所有包都会被丢弃。
- 手动限速与封禁仅保存在内存中，重启后需要重新设置；需要长期生效的封禁请使用 `--relay-network-blacklist`。
- 同一网络从其他共享节点转发过来的流量（ForeignNetworkPacket）同样计入该网络的统计与限制。

对应的管理 RPC 为 `api.instance.ForeignNetworkTrafficRpc`（见 `easytier-proto/proto/api_instance.proto`）。
