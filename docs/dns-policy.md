# EasyTier DNS 架构与搁置设计记录

## 当前架构概览

1. **配置模型（`easytier-proto/proto/core_config.proto` + `easytier-core/src/config/`）**：
   - 配置结构为 `DnsConfigRaw` / `DnsZoneConfigRaw` / `DnsRecordRaw` / `DnsResponseCode`。需要区分“缺省”与“空”的 repeated 字段统一用 `Repeated*` 单字段包装（`common.RepeatedString`、`RepeatedDnsZoneConfigRaw`、`RepeatedDnsRecordRaw`、`RepeatedDnsResponseCode`），包装类型自身就是透明数组。普通消息的 Serde 由 `pbjson_build` 生成；枚举包装按名称序列化、以及包装与 `RepeatedMessageModel` 之间的双向转换，由 `easytier-proto/build/repeated.rs` 扫描 descriptor 后生成。
   - `DnsRecordRaw` 采用结构化 `{ name, type: DnsRecordType, ttl, value }`。配置层 `ZoneConfigParsed` 用 `#[optionize(object = DnsZoneConfigRaw)]` 直接以 proto 类型为 Raw，只保留一份 Parsed 结构体；`DnsRecord::try_from` 拒绝 `$` 开头的名字、空白/控制字符与非法类型，`origin` / `domain` / `name` 统一经 `parse_name` 归一化。`ZoneConfig::try_from` 还会把已校验字段渲染成 zone 文本、交给 hickory 的 `txt::Parser` 解析一次，因此非法 RDATA 在配置加载时就会报错；运行时的 zone 构建仍走同一条解析路径。
   - 区域文件仍只由 Hickory（固定修订 `08f99330`）`txt::Parser` 解析 `$ORIGIN`、`$TTL`、`@`/相对域名与 `RecordSet` 组装：`impl Display for ZoneConfigParsed` 把已校验的字段渲染成 `$ORIGIN` / `$TTL` / RR 行，接收侧再交给 Hickory。由于记录名与 origin 在渲染前已校验，不存在从数据里注入指令（如 `$INCLUDE`）的路径。
   - `ConfigBase<Raw, Parsed, Data = ()>` 位于 `easytier-core/src/config/base.rs`：`serde(try_from = "Raw")`，序列化写回 Raw，`Deref` 到 Parsed，`update` 用 optionize 0.7.1 的 `Merge` 合并 raw patch 后重新 `Upgrade` 校验，失败的 patch 不会改动原配置。

2. **控制面与数据面（`easytier/src/dns/`）**：
   - **Peer 间同步**：`RoutePeerInfo` 仅广播 `GetExportConfigResponse` 的 SHA-256 摘要，摘要变化时由 `DnsPeerMgr` 通过 `DnsPeerMgrRpc::GetExportConfig` 按需拉取。zones 直接以 `core_config.DnsZoneConfigRaw` 传输，不再有渲染后的 zone 文本往返；接收侧先用 core `ZoneConfig::try_from` 校验，再渲染并交给 Hickory 解析。
   - **同机选举与聚合**：每个实例运行 `DnsNode`，通过抢占本机 `DNS_SERVER_RPC_ADDR` 竞选出唯一 `DnsServer`；各 `DnsNode` 定期向 `DnsServer`（`DnsNodeMgr`）发送摘要/快照心跳，节点过期后自动清理。
   - **桌面端**：`#[cfg(all(feature = "tun", not(mobile)))]` 下按域将 DNS 写入系统（Linux `systemd-resolved` DBus、macOS `/etc/resolver`、Windows NRPT），并由 `DnsServer` 绑定 `addresses` / `listeners`。
   - **Linux 普通 `/etc/resolv.conf`**：没有 `systemd-resolved` 时，退回 `ResolvConfConfigurator` 直接接管文件。普通 resolv.conf 不能按域分流，所以所有系统查询都会发往 Magic DNS，普通域名再由根 zone 转发到原上游。接管有前提：文件必须是普通文件，不能是 symlink，也不能被其他管理器管理；只能有一个上游；不能带 `trust-ad`、`no-reload`、`use-vc`。不满足时系统应用需要手工配置，虚拟网内的 Magic DNS 服务不受影响。
     - 原文件会被 rename 到 `/etc/.easytier-dns/original.conf`，并写入 `recovery.json` 记录。被接管的文件头部带 ownership 标记，另有一行 `# EasyTier DNS servers:` 记录写入的 `addresses`。地址是可配置的，所以不能靠某个固定地址判断文件是否由 EasyTier 管理；没有这一行的旧文件按默认地址 `100.100.100.101` 判断。
     - 同一时刻只有一个进程能接管：持有 `.easytier-dns/lock` 上排他 `flock` 的进程就是 owner。正常退出时，owner 把原文件 rename 回去；异常退出后，CLI 和 GUI 启动时会调用 `common::dns::recover_orphaned_system_dns()` 恢复。如果 owner 还活着，这个函数什么都不做。
     - 根 zone 和全局 resolver 读取系统上游时统一经过 `common::dns::read_system_conf()`：发现文件已被接管，就不加锁地从 `recovery.json` 读出原内容。`recovery.json` 是先写临时文件再原子 rename 的，所以未当选的进程、刚接手的 `DnsServer` 以及全局 `RESOLVER` 都能拿到真实上游，不会把 Magic DNS 自己的地址当成上游。
     - 如果文件被其他程序替换或改成 symlink，configurator 会把系统 DNS 交给新的写入者，此后不再写入，只打一次警告，`SystemDnsState` 不需要感知这件事；Magic DNS 记录照常提供。configurator 被关闭重建后（例如 TUN 重建）会重新判断是否可以接管。经常改写 `/etc/resolv.conf` 的系统建议使用 `systemd-resolved`。
   - **移动端（Android / iOS / macOS-NE / OHOS）**：`#[cfg(mobile)]` 下不直接 bind 系统虚拟地址，而是通过 `NicPacketFilter` + `tokio_smoltcp` 劫持目标为 `addresses` 的 UDP/TCP DNS 流量与 ICMP Echo，直接将抽象流/报文交给 Hickory（固定修订 `08f99330`）`Server`。

---

## 搁置与后续设计（Deferred Items）

以下特性在本次重构中明确暂缓，待后续独立设计与迭代：

1. **`[[dns.policy]]` 有序策略表设计**：
   - 放弃原先无序的 `[dns."origin".import]` map 与 `recursive` 布尔开关，后续拟改为有序数组 `[[dns.policy]]`（按声明顺序 first-match）。
   - 允许单条规则使用正则表达式匹配多个 zone 及任意层级子域（自然覆盖原先 `recursive` 语义并消除父子域优先级歧义）。
   - 落地前需系统敲定以下正交维度：
     - **方向分类**：`import`（接收远端 peer 导出记录）、`export`（对外导出本地 zone）、以及潜在的 `query`（查询访问控制）。
     - **匹配维度**：zone 正则、peer（peer_id / hostname / group）、记录名与 `DnsRecordType`（防止单个 peer 劫持他人主机名或注入敏感记录）。
     - **非对称默认动作**：本机自动生成的专属 zone（`<name>.<domain>`）默认允许导出，远端导出记录默认允许导入；用户自定义 `[[dns.zone]]`（尤其是带内网 `forwarders` 的 zone）默认仅本地生效，仅在显式 `export = true`（或命中导出策略）时才对外广播。

2. **跨节点间接转发回环检测**：
   - 目前 `DnsNodeMgr` 已从各 zone 与 system 兜底中剔除指向本机 `addresses`/`listeners` 的直接自环 forwarder；但系统 resolver 经本地 stub（如 `127.0.0.53`）再路由回本机的间接自环尚未处理；若 Peer A 的 forwarder 指向 Peer B、而 Peer B 又转发回 Peer A，仍需后续引入环路检测或转发跳数保护。

3. **同机混合 `no_tun` / `tun` 实例的竞选优先级**：
   - 当前所有同机实例平等竞选 `DnsServer`；若同机同时运行 `no_tun = true` 和带 TUN 的实例，后续可考虑让具备 TUN 的实例优先胜出，以便统一维护路由与系统 DNS。

4. **同名 Zone 精细优先级与增量同步**：
   - 同名 zone 多来源冲突时的精细排序（如本地优先、低延迟 Peer 优先）以及大 zone 场景下的增量快照同步。
