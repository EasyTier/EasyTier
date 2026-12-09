# Magic DNS 清理与简化计划

## 状态

P0–P6 已落地；仅剩间接自环（暂缓）与最终提交边界整理。本文是本分支（`feat/dns-policy`）magic DNS 模块的清理工作清单：每条记录现状、决定与进度。

最后更新：2026-12-10

## 约定（已拍板）

- **只有测试使用的 public API 不保留**：要么删除，要么在 `#[cfg(test)] mod tests` 内实现。
- **`RepeatedMessageModel` 的 `Extend` / `DerefMut` 保留**：为后续扩展预留，不算冗余。
- **`core_config.proto` 的 `reserved 5; reserved "txt";` 保留**：防止旧字段号被后来的人复用。
- **`dns.proto` 的 wire 格式可以改，且现在就改**。硬约束：zone file 的字段语义（`$ORIGIN`、`$TTL`、`@`、相对域名、TTL / RR 格式）继续交给 hickory 的 `txt::Parser`，不自己实现解析。
- 其余 review 项按实现时的判断取舍，决定逐条记录在下面。

## P0 必修

- [x] **移动端 cfg 代码与新的 `NameServerAddr` 不一致**：`easytier/src/instance/runtime_host.rs` 的 `mobile_tun_claims`（`#[cfg(all(feature = "tun", mobile))]`）已改为按 `endpoints()` 展开、用 `ip()` / `port()` 访问器取地址。顺带修了同一路径上的另一个必挂点：`factory::mobile_tun` 原来是私有 mod，`runtime_host` 通过完整路径引用 `MobileDnsClaims`，mobile 构建会报 E0603/E0433——已改为 `pub(crate) mod mobile_tun;`。
  - 验证方式：`RUSTFLAGS='--cfg mobile' CARGO_TARGET_DIR=/tmp/easytier-mobile-check cargo check -p easytier --no-default-features --features tun,magic-dns,management-rpc --lib`。DNS 相关文件不再报错；剩余 error 全部在 `common/network.rs`（`InterfaceState`/`InterfaceFilter`/`HashMap` 是 `#[cfg(not(mobile))]`，在 Linux 上强制 `mobile` 时会缺定义），属于强制 cfg 的假阳性，真实 Android 目标不会出现。
- [x] **Catalog root zone 重复 system forwarder**：`node_mgr::catalog` 不再给 root 分组追加 system forwarder（root 分组本身已经带着 `collect_zones` 生成的、经过本地地址过滤的 system zone），并且只在存在非 root origin 时才构建用于兜底链的 `Zone::system()`。
  - 遗留观察（未改，留待确认）：
    - 非 root 分组的兜底链用的是**未经过本地地址过滤**的 system forwarder。如果系统 resolver 指向本机 magic DNS，仍有转发自环风险；`collect_zones` 里对 system zone 做的本地地址过滤没有应用到这条链上。（P5 已修）
    - 只要存在非 root origin，`Zone::system()`（内部 `resolver_config()` 读系统 DNS 配置）仍会调用两次：一次在 `collect_zones`，一次在 `catalog` 构建兜底链。（P5 已修）

## P1 公共面与死代码

- [x] **ohrs 死代码清理**（`easytier-contrib/easytier-ohrs/src/runtime/local_dns.rs`）：已落地，890 → 426 行。
  - 删除 `forward_dns_upstream`、`encode_servfail_for_payload`、`resolve_authoritative_query`、`encode_error_response`、`DnsCatalog` 的解析链（`resolve_within_catalog` / `lookup_single` / `encode_dns_response` / `find_zone` / `is_empty_non_terminal` / `lookup_owner_in_zone`）与 `AuthoritativeAnswer` / `SingleLookup` / `ZoneLookupOutcome`；整块 `impl DnsCatalog`（约 320-496）变空后删除。
  - 删除 `#[cfg(test)] mod tests` 整块（只覆盖被删的解析路径）。
  - 删除随之无用的 import / const：`MAX_CNAME_CHAIN_DEPTH`、`MAX_PACKET_PLANE_EDNS_UDP_PAYLOAD`、`UPSTREAM_RECV_BUF_SIZE`、`UPSTREAM_FORWARD_TIMEOUT`、`physical_dns_servers`、`hickory_proto::op::{...}`、`serialize::binary::{...}`、`Duration`、`UdpSocket`、未使用的 `HashMap`。
  - `unregister_instance_packet_dns` / `clear_all_packet_dns` 去掉 `async`，3 处调用点去掉 `.await`。
  - 保留 `HIT_COUNT`、`CUSTOM_UPSTREAM_SERVERS`（仍有保留代码引用；删除转发逻辑后会变成只写，后续单独处理）；`ZoneData.soa` / `owner_names` 同理暂留。
- [x] **测试专用的 public API 收进 tests**：
  - `Zone::create_forward_zone_handler` 删除，测试改用 `create_forward_zone_handler_with_provider(RuntimeDnsIoProvider::default())`（P5 去掉 `_with_provider` 后缀，恢复 origin 名、provider 作参数）；
  - `impl From<Zone> for ZoneData` 删除，改为 `#[cfg(test)] pub(crate) fn zone_data_of(&Zone) -> ZoneData`（P3 删除 `ZoneData` 时一并删除）；
  - `ZoneGroup::iter_zone_handlers` 删除，测试改用 `iter_zone_handlers_with_provider`；
  - `DnsNodeMgr::new` / `Default` 删除，测试改用 `with_socket_context(SocketContext::default())`。
- [x] **可见性收窄**：`get_default_resolver_config` → 私有；`resolver_config` → `pub(crate)`；`try_refresh` → 私有；`DnsConfig::self_zone` → 私有。
- [x] **删除未用项**：`ChainedZoneHandler` 的 `Deref` / `DerefMut`；`CancellableTask` 泛型（只保留 `()` 版本）；`DirtyFlag::new`；`DirtyFlag::peek` → `#[cfg(test)]`；`RuntimeDnsResolver::new`（调用点改 `default()`）；`DnsZoneConfig` 别名；前端未使用的 `DnsZoneConfig` / `DnsRecord` 导出。
- [x] **magic IP 字面量收敛（部分）**：core 新增 `DNS_DEFAULT_SERVER_IP`，`DNS_DEFAULT_ADDRESSES` 与 `smoltcp.rs` 的 `DEFAULT_FALLBACK_V4` 改用它；ohrs 的 `MAGIC_DNS_FAKE_IP` 随 ohrs 清理一并替换。
- [x] **保留不动**：`RepeatedMessageModel` 的 `Extend` / `DerefMut`；proto 的 `reserved`。

## P2 重复逻辑收敛

- [x] **`dns.disabled` 下沉**：`DnsConfig::export_config` 内部处理 disabled（返回空导出），删除 `PeerContext` 默认实现、`GlobalCtx`、`peer_ospf_route` 三处判断；ospf 摘要改为“导出 zones 为空则不发”。
- [x] **两个 `dns_export_config` 实现合并**：`PeerContext` 默认实现与 `GlobalCtx` 都只剩一行委托。
- [x] **`DnsGlobalCtxExt` 改为 `GlobalCtx` 固有方法**：删除 trait 与 `dns/config.rs` 的 re-export；`dns_iter_zones` 改为返回 `Vec<ZoneConfig>`；两个方法共用私有 `dns_answer_inputs()`。
- [x] **`server.rs` rebind 合并**：先算 addresses/listeners 的展开集合与并集，未变化即返回；cfg 只保留 `desired_host` / `(desired_smoltcp, desired_host)` 的赋值。
- [x] **`runtime_host` stop 重复合并**：抽私有 `stop_dns_node(&mut Option<DnsNode>)`，`reconcile_dns_state` 与 `shutdown_runtime` 共用。
- [x] **`peer_mgr` 去掉 `into_parsed`**：快照直接借用 `DnsConfig`。
- [x] **`common/dns.rs` TXT 提取合并**：新增私有 `txt_record_text(&Lookup, domain)`，两处解析共用，统一 `.first()` 并去掉了 `[0]` 的 panic 路径。
- [x] **`endpoints()` 重复展开**：保留（接收侧规范化边界），不再改。
- 评估后保留（重复只有几行，抽 helper 引入的间接性大于收益）：
  - `server.rs` 两处 `match protocol → 注册 Tcp/Udp`；
  - `reload_catalog` / `reload_addresses` / `reload_listeners` 三个循环（各自逻辑不同，helper 需要泛型 async closure）；
  - `node_mgr` 的 `iter_addresses` / `iter_listeners`；
  - `node.rs` 两个 heartbeat select 分支；
  - `zone.rs` 两处 `ChainedZoneHandler` 包装、`node.rs` 两处 `SocketContext` 构造。

## P3 `dns.proto` 结构化（现在就做）—— 已完成

现状：`ZoneData { content, forwarders, fallthrough }`，发送端 `ZoneData::new` 把结构化记录格式化成 zone file 文本，接收端 `Zone::try_from` 再用 hickory 解析回来。

目标：wire 上直接放结构化记录，去掉发送端的文本格式化与跨节点的文本往返；**解析仍然只由 hickory 完成**。

方案：**删除 `dns.ZoneData`，wire 上直接复用配置层的 `core_config.DnsZoneConfigRaw`。**

理由：`DnsZoneConfigRaw`（`origin`、`ttl`、`records`、`forwarders`、`fallthrough`、`export`）和原本给 `ZoneData` 设计的结构化字段几乎一一对应，`export` 在接收侧被忽略即可（发送侧已经按 export 过滤）。这样不需要再维护一份平行的消息，也不存在两边字段同步的问题。

具体改动：

- `easytier-proto/proto/dns.proto`：
  - 删除 `ZoneData`；
  - `import "core_config.proto"`（DAG：dns → core_config → common）；
  - `GetExportConfigResponse { RepeatedDnsZoneConfigRaw zones = 1; }`；
  - `DnsSnapshot { RepeatedDnsZoneConfigRaw zones = 1; ... }`；
  - `fallthrough` 在 `DnsZoneConfigRaw` 里已经是 `RepeatedDnsResponseCode`，运行时直接读取，不再有 `repeated int32` 的二次表示。
- `easytier-core/src/config/dns/zone.rs`：
  - `ZoneConfig` 的 `Data` 收敛为 `()`（不再预生成 `ZoneData`）；`ZoneConfig = ConfigBase<DnsZoneConfigRaw, ZoneConfigParsed, ()>`；
  - 删除 `From<&ZoneConfigParsed> for ZoneData` 与 `ZoneData` 相关的数据推导；`dedicated()` 仍通过 `parsed.downgrade()` 得到 raw，可直接导出；
  - `DnsConfig::export_config` 改为 `iter_zones(...).filter(|z| z.export).map(ZoneConfig::into_raw).collect::<RepeatedDnsZoneConfigRaw>()`。
- `easytier/src/dns/zone.rs`：
  - `impl TryFrom<&DnsZoneConfigRaw> for Zone`：
    1. `ZoneConfig::try_from(raw.clone())` 完成 origin / 记录 / 转发器 / fallthrough 的校验（复用 core 的解析与 `DnsRecord` 校验）；
    2. 用 `DnsRecord: Display` 生成 `$ORIGIN` / `$TTL` / RR 行文本；
    3. 交给 hickory `txt::Parser` 解析出 `RecordSet`；
    4. `forwarders` / `fallthrough` 直接结构化读取，不再经过文本。
  - 因为文本由接收侧从已校验字段生成，`$INCLUDE` 预扫描可以删除（`$` 开头的名字会被 `DnsRecord` 校验拒绝，origin 也经过 `parse_name` 归一化）。
  - `ZoneGroup::try_from(&[DnsZoneConfigRaw])` 相应调整。
- 连带：`DnsSnapshot` / `GetExportConfigResponse` 的形状变化只影响 `peer_mgr`、`node_mgr`、`server` 的读写点；`easytier-proto/src/dns.rs` 删除 `ZoneData::new`。
- 需要同步修改：`easytier/src/dns/tests.rs` 与 `node_mgr.rs` 测试里的构造 helper（改为构造 `DnsZoneConfigRaw`）、ohrs `local_dns.rs`（现在直接读 `zone.data().content`，改为从结构化字段生成或复用 `Zone::try_from`）。
- 验证：`cargo test -p easytier-core --features proxy-packet --lib dns`、`cargo test -p easytier --lib "dns::"`、`cargo test -p easytier --bin easytier-cli dns`，以及 manual：异常 origin / 异常记录名会被拒绝。
- [x] 落地结果：`dns.ZoneData` 与 `ZoneData::new` 删除；`ZoneConfig` 的 `Data` 为 `()`，`DnsRecord` 的 RR 行渲染收进 `impl Display for ZoneConfigParsed`；运行时 `Zone::try_from(&DnsZoneConfigRaw)` 先经 core 校验、再由 hickory 解析渲染文本，`$INCLUDE` 预扫描删除；`DnsSnapshot` / `GetExportConfigResponse` 的 `zones` 为 `core_config.RepeatedDnsZoneConfigRaw`；`node_mgr` / `peer_mgr` / CLI / ohrs 与测试同步改造，`zone_data_of` 删除。

## P4 命名与收尾

- [x] **两个 `ZoneGroup` 重名**：配置层改名为 `ZoneConfigGroup`，运行时 `ZoneGroup` 保持不变。
- [x] **删除本地 `Fallthrough` 枚举**：配置/运行时统一用 proto `DnsResponseCode`，`FallthroughGroup = RepeatedMessageModel<DnsResponseCode>`；`zone_handler` 只在匹配处把 hickory `ResponseCode` 转成 `i32` 再 `try_from`，未知码自然不命中。
- [x] **逐项错误上下文**：决定接受字段级错误（与 `build/repeated.rs` 生成的转换保持一致）——optionize 的 `Upgrade` 错误带字段名（如 `origin:` / `name:`），但不带 `zones[i]` / `records[i]` 索引；结构化记录后错误信息仍可定位到字段。
- [x] **更新 `docs/dns-policy.md`**：架构一节按现状重写（`Repeated*` 包装与 build 生成、单份 Parsed + `object =`、`Display for ZoneConfigParsed` 渲染 + hickory 解析、`ConfigBase`/`update`、结构化 wire）。

## P5 第二轮审查（2026-12-10，Opus 复查 DeepSeek 的 P0–P4）

用户追加的决定：

- [x] **hickory 固定修订号**：`Cargo.toml` 的四个 hickory 依赖从 `branch = "main"` 改为 `rev = "08f99330…"`（即原 `Cargo.lock` 锁定的提交，实际代码不变）。
- [x] **`ZoneConfigGroup` 移到 `config/dns/zone.rs`**，与 `ZoneConfig` 放在一起。
- [x] **`dedicated` / `self_zone` 统一**：`ZoneConfig::dedicated` 改名 `ZoneConfig::self_zone`，与 `DnsConfig::self_zone` 一致。
- [x] **`RepeatedMessageModel` 字段 `models` → `items`**：与 proto `Repeated*` 的 `items` 对齐，`build/repeated.rs` 同步。
- [x] **`easytier/src/dns/config.rs` 删除**：常量并入 `dns/mod.rs`，并从 core 显式 re-export 运行时需要的 `DnsExportConfig` / `NameServerAddr` / `ZoneConfig` / `ZoneConfigParsed`。
- [x] **handler 命名回到 origin**：`create_memory_zone_handler` / `create_forward_zone_handler(provider)` / `iter_zone_handlers(provider)`；`_with_provider` 后缀是重写时加的变体，原名删掉后已无存在理由。
- [x] **`client_manager` 测试**：`#[allow(deprecated)]`（`enable_magic_dns` 已在 proto 标记 deprecated）从语句级挪到两个测试 helper 函数上，不再为绕 lint 引入临时变量。

复查 DeepSeek 工作发现并已修：

- [x] **wire 也用 `Repeated*` 包装（用户拍板）**：`Repeated*` 的约定是覆盖**所有** repeated 字段，不是配置专用；`GetExportConfigResponse` / `DnsSnapshot` 的 `zones` 保持 `core_config.RepeatedDnsZoneConfigRaw`。包装解包集中在 `peer_mgr` / `node_mgr` 三处，可以接受。（一度改成 `repeated`，已按此决定改回。）
- [x] **`Zone::try_from` 死分支**：forwarder 经 `endpoints()` 展开后 protocol / port 必有值且只有 UDP/TCP，原来的 `ok_or_else` / `unwrap_or_else(default_port)` / `bail!` 都不可达，改为 `unreachable!` 表达不变量，转换不再返回 `Result`。
- [x] **system 兜底不过滤本机地址 + 构建两次**：`DnsNodeMgr::catalog` 先算一次 `local_endpoints()`，`Zone::system().without_forwarders_in(&local)` 只构建一次并追加到**每个** origin（包括 root；root 不存在时补一个空分组）；`collect_zones(&local)` 不再混入 system zone。过滤逻辑移到 `Zone::without_forwarders_in`。

记录、未处理（待决定）：

- [ ] **间接自环（用户决定先不管）**：本机过滤只挡住 resolver 直接列出 magic DNS 地址的情况。Linux 上 resolver 常是 `127.0.0.53`（resolved stub），而 resolved 又会把 magic DNS 的域名路由回本机，此时查询不存在的名字仍可能经 fallthrough → system → resolved → 本机 绕圈。需要单独设计（例如非 root origin 不追加 system 兜底，或对 magic DNS 域名关闭 fallthrough 到 system）。
- [x] **`smoltcp` 通用栈下沉 core（用户拍板）**：`HijackStack` + `HijackPacketFilter` 移到 `easytier-core/src/gateway/smoltcp/hijack.rs`（`gateway::smoltcp` feature 门控，`magic-dns` 已启用），接口 seed 从劫持地址推导而不是 DNS 默认值；`easytier/src/dns/smoltcp.rs` 只保留 hickory 适配（`SmolUdpSocket` / `SmolTcpStream` / `SmolTcpListener`）和一层 `DnsSmoltcpStack` 门面。
- [x] **单元测试补回（用户要求）**：`peer_mgr` 16、`node_mgr` 11、`zone` 15，均已按新结构（`DnsZoneConfigRaw`、`CorePacketPlane`、`item` 包装）重写并通过；`easytier` 的 `dns::` 测试由 73 增至 100。
  - 与 origin 的差异：RPC 失败路径无法用未注册服务模拟（框架返回默认响应而不是错误），改为“对端 `dns.disabled`、导出为空”的失效路径；`refresh` 的失效结果一致。
  - 测试 helper（`start_test_instance` / `connect_instances` / `wait_route_appear` / `has_exported_zone`）在 `#[cfg(test)]` 内以 `pub(crate)` 共享。
- [ ] **每个提交单独编译**：现有 9 个提交里只有最顶上的能 `cargo check`（`magic_dns` 删除没带上 build script、`hickory_net` / `derive_more` 依赖落在使用它们之后的提交、`pub mod dns` 先于模块文件）。最终整理历史时重新划分提交边界，并逐个提交验证。
- `DnsRecord` 拒绝 value 里的换行 / 控制字符是必要的：value 原样拼进 zone 文本，换行可让下一行以 `$INCLUDE <绝对路径>` 开头读取本机文件。TXT 不受影响，presentation format 用 `\010` 等转义表示换行。hickory 的 `RData::try_from_str` 能单条解析，但 origin 固定为 `None`，`@` / 相对名要自己处理，违反“解析交给 hickory”的约定，因此保留整 zone 渲染。

## P6 第三轮清理（2026-12-10，按用户决定的收口）—— 已完成

用户对 P5 后复查的裁决：

- `ZoneConfig` ↔ `DnsZoneConfigRaw` 两个方向都保留：`TryFrom<DnsZoneConfigRaw>` 是 wrapper → model 的约束，`From<ZoneConfig>` 是 model → wrapper 的 `Into` 约束（optionize 生成的 Downgrade 会实例化）。上一轮把后者列为死代码是误判。
- 删 `ConfigBase` 的 `Data` 泛型；公开 API 破坏无所谓；`dns` 字段名不改；`Display for ZoneConfigParsed` 与 `DnsExportConfig` 别名先不动；不做零散的 `pub(crate)` 收紧，可见性保持 `pub`（`DnsPeerMgr` 例外见下）。
- `DnsSnapshot.addresses/listeners` 改用 `common.RepeatedUrl`。
- RDATA 校验用“空壳 hickory”：渲染整段 zone 文本交给 `txt::Parser`，不手写 RDATA 校验。
- `bound_endpoints` / `set_snapshot` 这类改名不做。

本轮改动：

- [x] `ConfigBase` 去掉 `Data`：删除 `data` 字段、`data()` / `into_data()` / `into_parsed()`，别名同步为 `ConfigBase<Raw, Parsed>`。
- [x] 删除未用依赖：workspace 与 `easytier` / `easytier-core` 的 `serde_with`，`easytier-core` 的 `delegate`、`indexmap`；删除 `utils::hostname()`。
- [x] 删除 `PacketRecvChan::try_send`（无调用者）与 `easytier-proto` 的空 `magic-dns` feature（含 `full` 里的引用）。
- [x] 删除 `config::dns` 里未用的 `pub use crate::config::ConfigBase`。
- [x] 删除运行时无调用的 owned `TryFrom<DnsZoneConfigRaw> for Zone`。
- [x] `ZoneGroup` 去掉 `Extend`、`AsRef` / `AsMut`、`IntoIterator` 的 `ref_mut`（只留 `owned` / `ref`）。
- [x] 删除 `dns/server.rs` 里两个只测 hickory、不触碰 `DnsServer` 的测试。
- [x] 测试专用 API 收进 `cfg(test)`：`DnsSmoltcpStack::new_channel`、`impl Default for RuntimeDnsIoProvider`。
- [x] `common.proto` 新增 `RepeatedUrl`，`DnsSnapshot.addresses/listeners` 改用它；运行时构造/解包同步。
- [x] `ZoneConfig::try_from` 增加空壳 hickory 校验：`Parser::new(&parsed.to_string(), None, None)` 解析一次，错误映射为 `records: …`；运行时解析保留。
- [x] 分层：`dns/mod.rs` 不再 re-export core 配置类型，各模块直接从 `easytier_core::config::dns` 导入。
- [x] `dns/utils/` 只剩一个文件：`zone_handler.rs` 提到 `dns/zone_handler.rs`，删除 `utils` 目录。
- [x] `Zone::system()` 用 `LowerName::from(Name::root())` 代替 `".".parse().unwrap()`。
- [x] `NameServerAddr::endpoints()` 返回 owned 迭代器，去掉 `node_mgr::local_endpoints` 里的 `collect`。
- [x] `DnsPeerMgr::snapshot` 只克隆一次 `DnsConfig`（删除 `GlobalCtx::dns_iter_zones`，`dns_answer_inputs` 改为 `pub(crate)`）。
- [x] `DnsPeerMgr::reconcile` 去掉每个 route 的 `self.clone()`（借用即可；若借用不过则保留 clone）。
- [x] `DnsPeerMgr` 与 `DnsPeerMgrInner` 改为 `pub(crate)`（Deref 的 Target 可见性随之为 crate 内；不新增方法）。
- [x] `DnsServer.packet_plane` 用 `#[cfg(mobile)]` 门控，去掉 `allow(dead_code)`。
- [x] `ChainedZoneHandler` 改名 `FallthroughZoneHandler`（它做的是把选中错误码转成 `Skip` 交给 catalog 的下一个 handler）。
- [x] `ZoneGroup` 不再用自定义 newtype：改回 `RepeatedMessageModel<Zone>` 别名（与 origin 一致，`Extend`/`DerefMut` 随之由模型提供）；`into_groups` / `iter_zone_handlers` 改为 `ZoneGroupExt` 扩展 trait（模型在 proto，无法 inherent impl）；原先的 `TryFrom<&[DnsZoneConfigRaw]>` 在唯一调用点改成 `iter().map(Zone::try_from).collect()`。
- [x] 拆分 `dns/server.rs`：平台配置器状态移到 `dns/system/state.rs`（`SystemDnsState`/`SystemDnsSlot`），移动端端点绑定移到 `DnsSmoltcpStack::bind`，server 只保留 hickory server 生命周期与 reload 循环。
- [x] `local_endpoints` 改名 `local_nameservers`（描述的是本机 magic DNS 服务的 nameserver 集合，不是“展开端点”这个动作）。
- [x] 更新 `docs/dns-policy.md` 与本文的状态行、进度日志。

本轮记录但暂不做（需要单独设计，不在清理范围）：

- 拆分 `dns/node.rs` 的选举循环与心跳循环（未做）。
- 拆分 `common/dns.rs` 的主机名解析与 magic DNS IO provider（两者有共用）。
- 合并 `DnsNodeInfo` / `DnsPeerInfo`，或把 `NameServerAddr` 拆成 entry / resolved endpoint。
- `DnsRecord` 的配置期名字/控制字符检查保留：它防的是渲染前的 `$INCLUDE` 注入，不属于 RDATA 校验。
- 测试 helper 收敛到 `test_support` 模块（当前 `peer_mgr` 单元测试从 `dns::tests` 借用，先记录）。
- `CorePacketPlane` 暴露的 `peer_rpc_mgr` / 完整 `Vec<Route>` 可以收窄成 DNS 需要的摘要与 peer 列表；本次只保证 `PeerInfoUpdated` 事件能驱动刷新，未改接口。
- `PeerInfoUpdated` 仍在每次路由信息更新时无条件广播（DNS 需要，非 DNS 用户也付一次 broadcast）；是否按订阅者门控留待后续。
- `Zone.forward` / `forwarders` 命名、`DEFAULT_ET_DNS_ZONE` 与 `DNS_DEFAULT_DOMAIN` 重复、`ZoneConfigParsed` 三层术语的文档化，本次未动。

## 已确认不处理（记录避免重复讨论）

- `DnsTunHandle` 是 struct 而非单实现 trait，cfg 分支是其固有结构，不做抽象合并。
- `smoltcp.rs` 的 `SmolUdpSocket` / `SmolTcpStream` / `SmolTcpListener` 受孤儿规则限制，是必要的薄包装。
- `ChainedZoneHandler::search` 的 fallthrough 覆盖是必要的（hickory 无内建 fallthrough）。
- `RepeatedMessageModel` 的 `Extend` / `DerefMut`、proto `reserved`：保留。

## 实施顺序

P0 → P1 → P3（wire）→ P2 → P4。

## 进度日志

- 2026-12-10：P6 完成——删除 `ConfigBase` 的 `Data` 泛型与未用访问器；清理未用依赖（`serde_with`、core 的 `delegate`/`indexmap`）、`utils::hostname`、`PacketRecvChan::try_send`、proto 空 `magic-dns` feature；删除运行时 owned `Zone` 转换与 `ZoneGroup` 未用 trait，测试专用 API 收进 `cfg(test)`；新增 `common.RepeatedUrl` 并用于 `DnsSnapshot`；`ZoneConfig::try_from` 用空壳 hickory 解析校验 RDATA；`dns/mod.rs` 不再 re-export 配置类型，`utils` 目录并入 `dns`，`ChainedZoneHandler` 改名 `FallthroughZoneHandler`；`DnsPeerMgr` 收为 `pub(crate)`，快照与 reconcile 去掉多余克隆。每步以 `cargo check` 验证（按用户要求未跑测试）。另修了 `wasm32-wasip1` 的 core 检查：`RegisterNIC` 辅助方法加回 `proxy-packet` 门控，wasi 事件映射补 `PeerInfoUpdated`。 随后补做：`ZoneGroup` 改回 `RepeatedMessageModel<Zone>` 别名（自由函数替代 newtype 方法）、`local_endpoints` → `local_nameservers`、`dns/server.rs` 拆分（`dns/system/state.rs` + `DnsSmoltcpStack::bind`）。
- 2026-12-10：P5——接手工作区里未提交的命名 / 位置 / hickory rev 改动并修复复查发现的问题（wire 包装按用户决定保留 `Repeated*`、`Zone::try_from` 死分支、system 兜底过滤与单次构建、handler 恢复 origin 名、client_manager 的 deprecated 处理）；通用劫持栈下沉 core `gateway/smoltcp`；按新结构补回 `peer_mgr` / `node_mgr` / `zone` 的单元测试。剩余待办见 P5（间接自环按用户决定先不管；提交边界整理留到最后）。

- 2026-12-09：建立本文档，记录 review 结论与决定；未改代码。
- 2026-12-09：P3 方案修订——不新增结构化 `ZoneData`，直接删除 `dns.ZoneData` 并复用 `core_config.DnsZoneConfigRaw` 作为 wire 类型；`ZoneConfig` 的 `Data` 收敛为 `()`。
- 2026-12-10：P2 完成——disabled 下沉到 `DnsConfig::export_config`，两个 `dns_export_config` 合并，`DnsGlobalCtxExt` 改为 `GlobalCtx` 固有方法，`rebind` 合并 cfg 分支，`runtime_host` stop 去重，`peer_mgr` 去掉 `into_parsed`，TXT 提取合并并修掉 `[0]` panic。其余微重复评估后保留（见节内说明）。
- 2026-12-10：P4 完成——配置层 `ZoneGroup` 改名 `ZoneConfigGroup`；删除本地 `Fallthrough`，统一用 `DnsResponseCode`；记录逐项错误上下文的取舍；重写 `docs/dns-policy.md` 架构一节。
- 2026-12-10：P3 完成——删除 `dns.ZoneData`，wire 改用 `core_config.DnsZoneConfigRaw`；`ZoneConfig.Data` 收敛为 `()`，zone 文本改由 `Display for ZoneConfigParsed` 渲染、仍由 hickory 解析；`Zone::try_from` 先做 core 校验，去掉 `$INCLUDE` 预扫描；测试 helper 改为构造 `DnsZoneConfigRaw`（`zone_data_of` 删除）。core 17、easytier `dns::` 69、CLI 1 个测试及默认 `cargo check` 通过。
- 2026-12-10：P1 的 ohrs 死代码清理落地（890 → 426 行），`MAGIC_DNS_FAKE_IP` 改用 core 常量，同步删除的解析链、测试块与 import/const 均已 grep 核对；保留 `HIT_COUNT` / `CUSTOM_UPSTREAM_SERVERS` / `ZoneData.soa` / `owner_names`。
- 2026-12-10：P1 主体完成——测试专用 API 收进 tests（`zone_data_of` 为临时 test helper）、可见性收窄、未用项删除、magic IP 收敛（core + smoltcp）。默认 `cargo check`、core 17 与 easytier `dns::` 69 测试通过。ohrs 死代码清单已核对但尚未落地（该 crate 因预存在的 hickory 漂移无法编译，删除属于文本级清理）。
- 2026-12-09：P0 完成。`runtime_host::mobile_tun_claims` 改用 `endpoints()`/访问器；`factory::mobile_tun` 改为 `pub(crate)`（移动端第二个必挂点）。`node_mgr::catalog` 不再给 root 追加 system forwarder，且仅在存在非 root origin 时才构建兜底 system zone。用强制 `--cfg mobile` 的 `cargo check` 验证 DNS 相关文件无错；默认 `cargo check` 与 `easytier` 的 69 个 `dns::` 测试通过。遗留：非 root 兜底链未做本地地址过滤（潜在自环）、system zone 仍可能构建两次，见 P0「遗留观察」。
