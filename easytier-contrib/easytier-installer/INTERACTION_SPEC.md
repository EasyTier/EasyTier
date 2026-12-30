# EasyTier 一键 Installer 全屏交互规格

全屏版继承 v0.3 的服务、网络配置、渠道和脚本约定。交互操作统一在会话内暂存，用户确认后由独立本机进程执行。

## 1. 设计原则（不可妥协）

1. **不带参数运行 = 进交互菜单**。只有显式带 `-y/--yes` 或显式子命令参数时才走非交互脚本模式。
2. **先查清楚，再让用户选，最后才下载**。所有环境检查、已有服务识别、磁盘与权限检查都在联网下载前完成，绝不先拉 30 MB 再报错。
3. **不替用户做主碰已有服务**。遇到不是本工具安装的服务/二进制/配置文件，默认动作是「保留或备份」，接管、覆盖、卸载都必须由用户显式确认。
4. **中英双语 + 方向键交互，报错说人话**。所有菜单、提示、确认、错误和帮助文案都走多语言文案表（i18n），不在代码里写死单一语言。所有选择项用 **↑/↓ 方向键移动、Enter 确认**，**绝不要求用户输入 1/2/3 编号**。错误消息只讲「发生了什么 + 接下来你能选什么」。
5. **EasyTier 原生语义优先**：
   - **初始节点（peer）默认为空**：EasyTier 本身没有官方默认公共节点，installer 绝不预填任何公共节点地址，留空即不主动连接初始节点。
   - **多网络是一等公民**：默认使用 EasyTier 原生多网络机制（方案 A）：**一个系统服务 + `config/*.toml` 多配置文件**。启停单个网络通过启用目录与停用目录之间的移动实现。
6. **基本参数极简、高级参数可跳过、完整 TOML 可手改**：添加/编辑网络时只强制走 4 项基本参数；高级选项默认跳过；最终写出的 `.toml` 把全部参数（含默认值）显式列出并附注释，方便用户后续直接手动编辑。
7. **操作前看清单，失败可回滚**。任何改动系统状态的动作执行前展示确认清单；升级/接管失败自动恢复到操作前状态。

---

## 2. 已核实的 EasyTier 事实（实现依据，避免落地走样）

以下事实均已对照当前 EasyTier 源码与 GitHub Releases 实际数据核实，实现时必须遵守：

| 事实 | 依据与影响 |
| --- | --- |
| 多网络机制 | `easytier-core --daemon --config-dir <dir>` 会加载 `<dir>` 下所有后缀为 `.toml` 的文件，**每个文件启动一个独立网络实例**（`manager.run_network_instance`）。文件名本身不要求等于实例 ID。 |
| 实例 ID 规则 | 实例 ID 取自 TOML 顶层的 `instance_id`（UUID）；缺省时每次启动随机生成。**只有文件名（去掉 `.toml`）恰好等于 `instance_id` 字符串时，EasyTier 才允许通过管理接口修改或删除该配置**（`is_managed_file`）。因此 installer 生成的每个 TOML 必须显式写入顶层 `instance_id = "<固定 UUID>"` 且文件名为 `<UUID>.toml`，`instance_name` 放顶层。 |
| `network_secret` 位置 | 密码写在 `[network_identity]` 表下的 `network_secret`，网络名写同表的 `network_name`（并与顶层 `instance_name` 同步）。 |
| 初始节点默认为空 | `easytier-core/src/config/toml.rs` 中 `get_peers()` 对缺省 `peer` 返回 `unwrap_or_default()`（空列表）。**EasyTier 没有默认初始节点**。因此不写 `[[peer]]`（或全部注释掉）即表示初始节点为空。 |
| 默认监听器展开规则 | CLI 省略 `--listeners` 且无 `--no-listener` 时（`easytier/src/core.rs:817`），以 `"11010"` 调用 `parse_listeners`，按 `IpScheme::VARIANTS` 展开并加 `protocol_port_offset`（`easytier-core/src/connectivity/protocol/mod.rs:44`）：`tcp`/`udp` 偏移 0（11010）、`wg`/`ws` 偏移 1（11011）、`quic`/`wss` 偏移 2（11012）、`faketcp` 偏移 3（11013，默认编译/配置中不启用 faketcp 时作为注释示例列出）。`ws`/`wss` 展开后带尾部 `/`（如 `ws://0.0.0.0:11011/`）。 |
| 多 `.toml` 与监听器 | 同一服务进程内多个本地 `.toml` 各自配置实例；默认模板把 `listeners` 显式写为上述同一组默认地址，不强行给每个网络改端口。TCP 监听在 Linux 启用 `reuse_port`（`easytier/src/socket/tcp.rs:396`）；若某平台/协议报端口占用，installer 在预检或启动检查阶段明确提示，并引导用户在「高级选项 → listeners」里调整或设为空列表（纯客户端不监听）。 |
| `--check-config` 与 DHCP | 二进制自带 `--check-config --config-file <路径>`。`dhcp = true` 时模板中 `ipv4` 写成**注释示例**（`# ipv4 = "10.144.144.2/24"`），避免非空 `ipv4` 与 `dhcp = true` 同时存在引发歧义。该写法已用 `target/release/easytier-core --check-config` 实测通过（退出码 0）。 |
| 单独停用/删除网络生效方式 | `easytier-cli` 子命令没有暴露 `delete-network` / `run-network` 命令行入口。方案 A 下新增、修改、启停、删除本地网络后需**重启一次系统服务**生效。重启前必须用 `--check-config` 逐个预检全部启用配置，任何一份不过就不动运行中的服务。 |
| Release / Pre-release / Nightly | 正式版如 `v2.7.2`（`prerelease=false`）；带版本号的测试版标为 `prerelease=true`；**Nightly 是固定 tag `nightly` 的滚动 Pre-release**，其 zip 内版本段仍是构建版本号（如 `easytier-linux-x86_64-v2.7.2.zip`），下载 URL 必须用 release 的 `tag_name`（`nightly`）拼接，并附带 `SHA256SUMS`。 |
| 包命名与平台标识 | zip 名为 `easytier-<os>-<arch>-<包内版本>.zip`。Linux/macOS/Windows/FreeBSD 平台标识示例：`linux-x86_64`、`linux-aarch64`、`macos-aarch64`、`windows-x86_64`、**`freebsd-13.2-x86_64`**。 |
| FreeBSD 包与解压目录 | GitHub Release 提供 `easytier-freebsd-13.2-x86_64-v2.7.2.zip`（Nightly 亦有），主仓 `easytier/Cargo.toml` binstall 配置为 `x86_64-unknown-freebsd`、内层目录 `easytier-freebsd-13.2-x86_64/`。**解压后不要硬编码内层目录名，应在解压目录中递归查找 `easytier-core` 和 `easytier-cli` 可执行文件**。 |
| FreeBSD 服务后端 | `service-manager` 0.8 在 FreeBSD 上使用 `Rcd`（`/usr/local/etc/rc.d/<服务名>`，rcvar `<服务名>_enable`）。`easytier-cli` 自带 FreeBSD rc.d 脚本实现（`easytier/src/service_manager/mod.rs` 的 `make_rcd_script`）：用 `/usr/sbin/daemon -c -S -T <name> -p <pidfile> <procname> <options>` 包装，`--daemon` 参数在 EasyTier 里只是注册 daemon guard 防止无网络时退出，与 rc.d 兼容。FreeBSD 实机需验证 rc.d 启停、自启与状态查询。 |
| 最低支持版本 | **v2.7.0 起**（更早版本服务管理参数形式不同且缺 `SHA256SUMS`）。 |
| 默认安装目录 | Linux / FreeBSD / macOS：`/opt/easytier`；Windows：`%ProgramFiles%\EasyTier`（通过 `ProgramW6432` 取 64 位目录）。 |
| 服务管理入口与服务名 | 通过 `easytier-cli service --name <服务名> install/status/start/stop/uninstall` 管理；**全平台默认服务名统一为 `easytier-core`**（详见 2.1）。 |
| 接管旧 `script/install.sh` | 旧脚本在 Linux 创建 `/etc/systemd/system/easytier@.service`（模板实例）或 `/etc/init.d/easytier`（OpenRC），配置在 `<安装目录>/config/*.conf`。接管时把启用/运行中的 `.conf` 转成 `config/<UUID>.toml`（修正错误键 `foreign_network_whitelist`，原 `.conf` 保留备份不删）。 |

### 2.1 为什么默认服务名统一用 `easytier-core`

- 全平台（Linux、FreeBSD、macOS、Windows）默认服务名统一为常量 **`easytier-core`**，不再出现 Linux 叫 `easytier`、macOS 叫 `easytier-core` 的分叉。
- 与 GUI 桌面版的服务名 `easytier` / `easytier-gui`、旧 `install.sh` 的 `easytier` / `easytier@<实例>` 天然区分，用户机器上已装 GUI 或旧脚本时**默认安装不会撞名报错**。
- macOS 现有 `easytier-cli` 依赖的 `service-manager` 对包含 `easytier` 子串的服务名存在混淆风险（会把 `easytier-gui` 等误认）；`easytier-core` 与 GUI 的 `easytier` 互不包含，避开该冲突，**无需等待修改 `service-manager-rs`**。
- 普通安装流程**不再单独询问服务名**（确认清单里展示 `easytier-core` 即可）；仅在并存安装等场景需要换名时，通过高级选项或 `--service-name` 指定。

---

## 3. 运行入口

| 调用方式 | 行为 |
| --- | --- |
| 终端内运行 `easytier-installer` | 先通过 sudo、doas 或 UAC 提权，进入全屏界面 |
| 无终端，未指定子命令或 `-y` | 打印帮助和示例，退出码 2，不提权、不安装 |
| 显式子命令或 `-y` | 普通终端同步执行。无子命令的 `-y` 等同安装。TTY 写操作未传 `-y` 时保留清单和确认 |
| `--help` | 直接打印当前语言的帮助 |

无法进入原始输入模式或 TERM=dumb 时，提示使用显式命令。退出全屏时恢复光标、回显和原屏，留下最近查看的任务摘要和记录路径。

## 4. 全屏界面与按键

界面语言按 `--lang`、已存偏好、系统 locale、英文的顺序决定。Language / 语言保存 zh-CN 或 en，切换时保留草稿。所有提示和错误走双语表。遵守 NO_COLOR，焦点用反显与 > 标识，已选值用 (*)，风险用 !。

| 屏幕 | 布局 |
| --- | --- |
| ≥100×28 | 概览左操作、右网络表和摘要。管理页左表右详情。执行页左步骤右日志 |
| ≥80×24 | 顶部常用操作与更多菜单，表格和详情上下排列 |
| ≥60×18 | 单栏，分页查看长文本和执行日志 |
| 更小 | 要求放大，不接受确认。恢复尺寸时重置危险按钮 |

方向键或 j/k 移动，Tab 和 Shift+Tab 切换焦点，Enter 打开或接受，Esc 逐层返回。n 新增，a 查看变更，r 刷新运行态，? 查看帮助。PgUp/PgDn 翻阅明细，End 恢复日志跟随。q 或 Ctrl+C 请求退出。有草稿时默认继续编辑，明确放弃才退出。已受理的任务只会脱离观察。

编辑框按字素簇移动，中文按终端显示宽度计算。普通字符包括 q 和 ? 都作为输入，粘贴换行不会触发提交。密码两次输入，无字符、星号或长度回显。空密码另行确认。

## 5. 自检与概览

联网前检查平台、服务管理器、管理员权限、绝对目录、可写性、剩余空间（至少 200 MiB）、安装记录、现有服务及配置。普通安装使用默认目录和服务名。只有文件模式可在无支持的服务管理器时使用。

概览结合三类信息。

- 安装记录和两目录 TOML 构成磁盘基线。服务定义、注册状态、自启、运行状态及迁移来源一并核对。
- 服务状态和进程号独立采样。只对已确认归属的运行服务调用可信 CLI，按本地启用实例的 UUID 查询 node 和 peer JSON。核对实例、本机行和监听进程，排除本机并按对端 ID 去重。计数含中继。未知、上次采样、零对端、停用和尚未创建分别显示。
- 表格待应用列来自会话草稿。停用尚未应用时保留实时值。网络名称可重复，以原始文件识别每一行。详情显示文件、实例 ID、采样、监听与路由。

## 6. 阶段二：版本渠道与下载源选择

进入会用到程序包的动作后，先展示版本渠道方向键菜单，**确认后才下载 zip**。

```text
> Release 最新稳定版
  Nightly 每日构建
  Pre-release 测试版
  指定版本或 tag
  本地 zip
  自定义 URL
  代理设置
  查看模板默认值变化

```

**各分支规则**：

- **正式版**：请求 `<releases>/latest/download/SHA256SUMS`（或经 `--gh-proxy`）解析最新稳定版 `X.Y.Z`，确认 `SHA256SUMS` 中存在当前平台 zip。
- **Nightly**：请求 `https://api.github.com/repos/EasyTier/EasyTier/releases/tags/nightly`（API 不通且配了代理时回退直接取 `<releases>/download/nightly/SHA256SUMS`），获取资产与 `updated_at`。
  - 下载 URL 固定为 `<releases>/download/nightly/<zip文件名>`，**不能拼成 `download/vX.Y.Z`**。
  - `installer.toml` 记录渠道 `nightly`、包内版本（如 `2.7.2`）和本次 zip 的 SHA256。升级时若远端 zip 的 SHA256 与上次安装记录一致，提示「当前 Nightly 与远端最近构建一致」，方向键选「仍然重新安装 / 返回」。
- **Pre-release 列表**：请求 `GET /repos/EasyTier/EasyTier/releases?per_page=20`，过滤 `draft == false && prerelease == true` 且 `tag_name != "nightly"`，最多取最近 10 个，用方向键列表展示（每项含 tag 与发布日期，Esc 返回）：
  ```text
  最近的测试版（Pre-release）：
    ● v2.7.1    发布于 2026-11-16
    ○ v2.7.0    发布于 2026-10-06
  ```
  选中后先取该 tag 的 `SHA256SUMS` 确认有当前平台包；低于 `v2.7.0` 提示不支持并返回该列表。
- **手动指定**：输入 `2.7.2` 自动补 `v` 为 `v2.7.2`；非 `vX.Y.Z` 的自定义 tag 走按 tag 查 `SHA256SUMS` 逻辑。
- **本地 zip / 自定义 URL**：本地路径解压后递归找到 `easytier-core` 并用 `--version` 验证；自定义 URL 若无 SHA256 可用，用默认取消的弹窗确认「无法验证完整性，是否继续？」。

### 6.2 无 `SHA256SUMS` 的兜底

若所选 release 没有 `SHA256SUMS`，不直接失败退出，弹出方向键选择（默认第二项）：

```text
! 该版本（vX.Y.Z）暂未提供 SHA256SUMS 校验文件。
请选择：
  ○ 下载并跳过哈希校验（存在安全风险）
  ● 换用其他版本（推荐）
```

---

## 7. 首次安装

1. 选择安装系统服务或仅解压文件。接受默认目录或指定绝对路径。并存安装需使用不同目录和服务名，已有服务保持原状。
2. 按第 6 章选择渠道。预览核对平台资产和摘要。本地 zip 绑定绝对路径和选择时的 SHA256，仍标为未验证来源。远端缺清单必须显式同意，错误清单或摘要不符不能跳过。
3. 系统服务可添加本地网络、连接配置中心或先空载。仅文件模式直接预览，跳过网络、注册、启动和观察。
4. 在网络列表按 n 可继续增加网络。按 a 查看变更，逐项核对，再移动到应用按钮并确认。默认焦点为取消。

## 8. 网络管理与升级

### 8.1 识别与接管

切换目标时按服务名和目录选择。处理非本工具安装前先选取消、并存、接管、备份后替换或卸载。接管保留备份，仅迁移启用或正在运行的旧脚本实例。配置文件、服务定义和外部导入来源在执行前核对。默认保留 GUI、旧服务和未选择的安装。

### 8.2 网络表单

从列表选中网络后按 Enter 打开操作。新增时依次选 DHCP 或静态 IPv4 CIDR、填写名称、确认密码、填写可空的初始节点。多个节点以空格分隔，裸 IP:端口补 tcp。第四项之后焦点直接到暂存，向上可展开高级选项。

高级设置支持默认监听器、自定义监听器、纯客户端模式和子网路由。编辑可保留原值。部分平台或版本不能共享 TCP 端口，可为不同网络分配不同端口或选择不监听。IPv6 子网路由是否受支持以目标 core 的检查结果为准。

编辑只更新用户选择的字段，保留原文件名、ID、注释、未知参数及未改的 peer 附加字段。密码默认保留，初始节点可以保留、替换或清空。Esc 先取消输入，再离开表单。未暂存的编辑需要确认放弃。

#### 生成的 TOML 规则（第 6 点反馈：全部参数显式列出）

- 文件名 `config/<instance_id>.toml`，顶层写 `instance_id = "<同一 UUID>"`、`instance_name = "<网络名>"`、`dhcp = true|false`；静态时写 `ipv4 = "..."`，DHCP 时把 `ipv4` 以注释示例写出。
- `[network_identity]` 下写 `network_name`、`network_secret`。
- **初始节点非空**：按顺序写多个 `[[peer]]` 块（每块含一行 `uri = "..."`）；**初始节点留空**：不写有效 `[[peer]]`，保留注释说明 `# 初始节点默认为空（未配置 peer，不主动连接任何初始节点）`，需要时取消注释示例即可。
- **完整默认模板**：把当前 EasyTier 版本的所有配置参数（包括 `mapped_listeners`、`exit_nodes`、IPv6 相关字段以及 `[flags]` 下全部默认字段）**全部显式写出**，并配中文/英文注释说明每个参数的含义和默认值。模板详见 **附录 A**（该模板已用 EasyTier `--check-config` 实测通过）。
- **写前校验**：保存前用目标版本的 `easytier-core --check-config --config-file` 校验该文件，通过才视为有效。

### 8.3 暂存和预览

所有修改留在内存中。每个网络按最终差异计为一项。改名加停用算一项，停用再启用归零。撤销待删除可恢复此前编辑，撤销新增直接去掉该行。删除默认归档到 `backup/config-removed-<时间戳>/`，彻底删除另行确认。启用文件在 `config/`，停用文件在 `config-disabled/`。

配置中心地址脱敏，可添加、更换或移除。远端下发网络由 Web 控制台管理。混用本地网络时提示名称或地址冲突。全部停用且无配置中心时默认空载，可明确选停服。

预览按对象展示差异和受影响范围。密码只标记变动。确认后统一写盘，正常路径只重启一次。所有运行网络会短暂中断，经停用网络连接的 SSH 需要其他管理入口。未提交就退出或断线不会改动安装。

### 8.4 升级与恢复

升级可与网络草稿一起确认。默认保留每个旧参数。版本页可以对比安装器内置模板，仅逐项采纳原默认注释与现值相符的变化。目标 tag 没有通用默认值导出接口。撤销升级同时撤销附带的默认值采纳。

执行器在目标文件系统暂存安装包，支持断点续传。核对 SHA256、解压并检查实际 core 版本。用目标 core 预检启用和停用的全部配置，再核对基线。任一检查失败不停止旧服务。按需备份和更新服务，跳过未变化的文件，启动后每 500 ms 观察一次，共 12 次。服务存活不保证每个网络已经连通。切换中失败时逆序恢复程序、配置、安装记录和服务，恢复失败保留工作目录。

## 9. 卸载

先处理现有草稿。列出目标目录、服务、受管文件和影响。默认先将配置导出到管理员主目录下的 `easytier-config-backup-<时间戳>/`，导出失败不停止服务。清除模式额外确认删除本地配置和受管备份，保留此前外部导出和未知文件。原目标消失后仍可用另一份安装器查看执行记录。

## 10. 非交互子命令与参数规格（供脚本与自动化使用）

保留 `install` / `update` / `uninstall` / `status` 四个子命令，参数和语义与交互版对齐：

| 子命令 | 行为与关键参数 |
| --- | --- |
| `install` | 安装或覆盖升级并应用指定配置。<br>渠道参数（互斥）：`--channel release`（默认）/ `--channel nightly` / `--channel prerelease` / `--version <版本或tag>` / `--package-url <URL>` / `--package-file <本地zip>`。<br>多网络参数（**以 `--network <名称>` 为一组的起点可重复多次**）：每组后跟 `--network-secret <密钥>`（必填）、`--ipv4 <CIDR>`（不传则默认 DHCP）、`--peer <URL>`（**可重复多个，不传则初始节点为空 `[]`**）、`--proxy-cidr <网段>`（可多个）、`--listeners <URL1,URL2>`（可选，不传用默认监听器列表）。<br>其他：`--config-server <URL>`、`--install-dir <目录>`、`--service-name <名称>`（默认 `easytier-core`）、`--no-service`（仅装文件）、`--lang <zh-CN\|en>`、`--gh-proxy <前缀>`、`-y/--yes`。<br>**安全规则**：未传 `-y` 且 stdin 是 TTY 时，先展示确认清单并用方向键确认；若默认服务名 `easytier-core` 已被非本工具占用，**在下载前报错退出**（本地化中文/英文说明，提示加 `--takeover` 或换 `--service-name`，绝不擅自卸载，也不先下载 30 MB）。 |
| `update` | 升级或切换渠道，默认保留现有配置和所有显式参数值（除非显式传了 `--network` 或 `--adopt-new-defaults`）。渠道参数同 `install`。非本工具安装需加 `--takeover` 确认接管。 |
| `uninstall` | 默认卸载服务并归档备份配置；加 `--purge` 才删除配置（TTY 下未加 `-y` 仍需确认）。`--install-dir` 指定目录。 |
| `status` | 打印安装目录、EasyTier 版本、安装渠道、服务名与运行/自启状态、配置中心地址（脱敏）、`config/` 与 `config-disabled/` 下每个网络的名称、实例 ID、虚拟 IP 和密钥脱敏信息。非交互环境直接输出纯文本。 |

`--help` 与参数错误提示同时提供英文和中文（按 `--lang` 或系统 locale 输出）。

---

## 11. 本机执行与断线处理

最终确认后，通过仅管理员可用的 Unix 域套接字或 Windows 命名管道传递计划。执行器按目录、服务名顺序取锁，锁内检查文件集合、内容、服务定义、安装记录和导入来源，持久化受理状态后才开始执行。文件模式只取目录锁。发现外部修改就中止，重新加载后再编辑确认。

执行器使用安装目录外的副本。systemd 采用临时服务，其他 Unix 建立独立会话，Windows 视 Job Object 使用脱离进程或系统计划任务。SSH 或观察端退出后任务继续。重进按任务号跟随或从执行记录查看。任务状态和有序脱敏事件通过同目录临时文件同步并替换，不保存原始计划、密码、签名 URL 或 CLI 输出。

记录目录为 Linux 的 `/var/lib/easytier-installer/runs`、FreeBSD 的 `/var/db/easytier-installer/runs`、macOS 的 `/Library/Application Support/EasyTierInstaller/runs` 或 Windows 的 `%ProgramData%\EasyTierInstaller\runs`。保留最近 20 条完成记录，运行中、结果未知或恢复未完成的记录另行保留。执行器被强杀、掉电和磁盘损坏可能使结果未知。请核对现场，安装器不会自动重放。

## 12. 范围与已知边界

1. **支持平台**：
   - Linux：x86_64、aarch64、32 位 ARMv6+、riscv64、loongarch64、ppc64le（init 支持 systemd 与 OpenRC；非 systemd/OpenRC 的发行版仅支持 `--no-service` 文件安装并明确提示）。
   - macOS：Intel x86_64 与 Apple Silicon aarch64（launchd，服务名 `easytier-core`）。
   - Windows 10 及以上：单一 exe 安装包（Windows 服务，服务名 `easytier-core`）。
   - **FreeBSD：x86_64**（rc.d 脚本 `/usr/local/etc/rc.d/easytier-core`，下载官方 `freebsd-13.2-x86_64` zip）。
2. **不支持**：OpenWrt、MIPS / MIPSEL、FreeBSD 非 x86_64 架构（官方 release 无对应预编译 zip）。检测到后明确提示支持范围并退出，不写系统文件。
3. **服务名兼容策略**：全平台默认 `easytier-core`；不与 GUI 的 `easytier`/`easytier-gui` 或旧脚本的 `easytier`/`easytier@*` 冲突。用户显式 `--service-name easytier` 或 `easytier-gui` 时给出警告：该名称可能与 GUI 或旧脚本混淆，确认后才使用。
4. **不接管的内容**：
   - GUI 私有网络配置存储（只识别其系统服务和二进制位置，不解析 GUI 私有数据库）。
   - 配置中心远端下发网络的内部编辑（提示「由配置中心下发的网络请前往 Web 控制台管理」）。
5. **并发保护**：安装目录外的稳定锁文件协调所有安装器写操作。手工编辑器不持锁，请避开维护窗口。
6. **事务安全**：所有 TOML 先生成临时文件并 `--check-config` 通过，再原子替换落盘；任何中途失败走 Undo 回滚。
7. **显式默认值固化说明**：生成配置包含全部 `[flags]` 默认值，便于用户直接编辑；跨大版本升级时按 8.4 提供默认值差异提示。

---

## 13. 验收矩阵

| 场景 | 核对项 |
| --- | --- |
| 入口与布局 | 非 TTY 裸运行退出 2，显式命令不进入全屏。两种语言、100×30、80×24、60×18、过小终端和恢复 |
| 配置 | 两网 UUID、45 个 flags、空 peer、静态 CIDR、隐藏密码、保留手写字段、撤销和合并 |
| 事务 | 预览前不写盘，合并升级只重启一次，冲突不停止旧服务，失败恢复配置与服务 |
| 断线 | 受理后退出观察端，重进同一任务，检查日志、锁和服务状态 |
| 平台 | Linux systemd / OpenRC、macOS launchd、Windows SCM、FreeBSD rc.d 实际安装及卸载。核对其他服务未改动 |

## 附录 A：生成的完整默认 TOML 模板

以下为 installer 写出的完整模板样例（已用 `easytier-core --check-config --config-file` 实测通过）。
实际生成时由代码按用户表单结果填入 `instance_id`（真实 UUID）、`instance_name` / `network_name`、`network_secret`、`dhcp`（或 `ipv4`）、可选 `[[peer]]` 和可选 `[[proxy_network]]`，其余参数与 `[flags]` 全部默认值按下面显式列出：

```toml
# ==================== 基础网络参数 ====================
# 实例唯一 ID（UUID）。文件名保持为 <instance_id>.toml 且与此一致，便于管理接口识别。
instance_id = "00000000-0000-0000-0000-000000000001"
# 显示用的实例名称（修改它不会改变实例 ID）。
instance_name = "home-net"
# 本机对外展示的主机名（默认不设置，注释掉即使用系统默认主机名）。
# hostname = ""

# IPv4 自动获取：true 开启 DHCP（忽略静态 ipv4），false 使用下方静态 ipv4。
dhcp = true
# 静态虚拟 IPv4（CIDR），仅当 dhcp = false 时生效，请改成你的地址后取消注释。
# ipv4 = "10.144.144.2/24"

# IPv6 与 IPv6 公网地址（一般保持默认即可）。
# ipv6 = "fd00::2/64"
ipv6_public_addr_provider = false
ipv6_public_addr_auto = false
# ipv6_public_addr_prefix = "fd00::/64"

# ==================== 监听与出口 ====================
# 本机监听的协议地址。对应 EasyTier 省略 listeners 时按基础端口 11010 展开的原生默认值：
# tcp/udp 11010，wg/ws 11011，quic/wss 11012（faketcp 默认不启用，需装驱动时自行取消注释）。
listeners = [
    "tcp://0.0.0.0:11010",
    "udp://0.0.0.0:11010",
    "wg://0.0.0.0:11011",
    "ws://0.0.0.0:11011/",
    "quic://0.0.0.0:11012",
    "wss://0.0.0.0:11012/",
    # "faketcp://0.0.0.0:11013",
]
# 映射监听器（公网端口映射宣告），默认空列表。
mapped_listeners = []
# 要使用的出口节点 IP 列表（最多可配多个），默认不使用出口节点。
exit_nodes = []
# 网段代理 / 子网路由（默认不宣告任何子网；如需宣告取消下方注释并填写）。
# [[proxy_network]]
# cidr = "192.168.10.0/24"

# ==================== 网络身份与初始节点 ====================
[network_identity]
network_name = "home-net"
network_secret = "change-me"

# 初始节点（EasyTier 原生默认 peer 列表为空 []，即不内置任何默认节点！）：
# 如需连接指定初始节点，取消注释并按需添加多个 [[peer]] 块；不添加则不主动连初始节点。
# [[peer]]
# uri = "tcp://192.0.2.10:11010"

# ==================== 高级标志位（全部列出 EasyTier 当前 schema 默认值） ====================
[flags]
default_protocol = "tcp"
dev_name = ""
enable_encryption = true
enable_ipv6 = true
mtu = 1380
latency_first = false
enable_exit_node = false
no_tun = false
use_smoltcp = false
relay_network_whitelist = "*"
disable_p2p = false
relay_all_peer_rpc = false
disable_udp_hole_punching = false
multi_thread = true
data_compress_algo = "None"
bind_device = true
enable_kcp_proxy = false
disable_kcp_input = false
disable_relay_kcp = false
proxy_forward_by_system = false
accept_dns = false
private_mode = false
enable_quic_proxy = false
disable_quic_input = false
foreign_relay_bps_limit = 18446744073709551615
multi_thread_count = 2
enable_relay_foreign_network_kcp = false
encryption_algorithm = "aes-gcm"
disable_sym_hole_punching = false
tld_dns_zone = ""
p2p_only = false
quic_listen_port = 4294967295
disable_tcp_hole_punching = false
disable_relay_quic = false
enable_relay_foreign_network_quic = false
lazy_p2p = false
need_p2p = false
instance_recv_bps_limit = 18446744073709551615
disable_upnp = false
disable_relay_data = false
enable_udp_broadcast_relay = false
prefer_peer_relay = false
enable_udp_fec = false
enable_udp_fec_kcp = false
enable_udp_fec_quic = false
# socket_mark = 0  # 默认未设置（null）；取消注释并改为整数可设置 socket mark

```
