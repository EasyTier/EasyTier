# EasyTier 一键 Installer 交互规格（评审稿 v0.3）

状态：**评审中，未实现**。本文档定稿前不改 installer 代码。评审通过后在实现 PR 中同步更新 README。
本版变更（相对 v0.2）：支持中英双语、全部菜单改为 Pro installer 同款方向键上下选择、初始节点默认留空、网络表单拆分为「4 项基本参数 + 默认跳过的高级选项」、新增 FreeBSD x86_64 支持、全平台默认服务名统一为 `easytier-core`、生成的 TOML 显式列出全部参数及默认值。

---

## 1. 设计原则（不可妥协）

1. **不带参数运行 = 进交互菜单**。只有显式带 `-y/--yes` 或显式子命令参数时才走非交互脚本模式。
2. **先查清楚，再让用户选，最后才下载**。所有环境检查、已有服务识别、磁盘与权限检查都在联网下载前完成，绝不先拉 30 MB 再报错。
3. **不替用户做主碰已有服务**。遇到不是本工具安装的服务/二进制/配置文件，默认动作是「保留或备份」，接管、覆盖、卸载都必须由用户显式确认。
4. **中英双语 + 方向键交互，报错说人话**。所有菜单、提示、确认、错误和帮助文案都走多语言文案表（i18n），不在代码里写死单一语言。所有选择项用 **↑/↓ 方向键移动、Enter 确认**（与 EasyTier Pro installer 完全一致），**绝不要求用户输入 1/2/3 编号**。错误消息只讲「发生了什么 + 接下来你能选什么」。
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

## 3. 运行入口与非交互规则

### 3.1 三种调用方式

| 调用方式 | 行为 |
| --- | --- |
| `easytier-installer`（不带参数，stdin 和 stdout 都是终端） | 进入**交互式主流程**（方向键菜单 + 双语） |
| `easytier-installer`（不带参数，stdin 或 stdout 不是终端，例如管道、CI） | **不自动安装**，按当前语言打印帮助和 3 个常用非交互命令示例后退出，退出码 `2` |
| `easytier-installer -y`（无子命令，非交互环境） | 默认全新安装正式版到默认目录、服务名 `easytier-core`；若该服务名已被非本工具占用，**在下载前报错退出不碰它** |
| 显式子命令：`install` / `update` / `uninstall` / `status` | 走非交互/指定动作路径（参数规则见第 10 章）；显式子命令在非 TTY 下可直接执行，在 TTY 下若未传 `-y` 会先展示确认清单并用方向键确认 |

### 3.2 权限提升

- 需要改系统服务或写安装目录时要求管理员权限。
- Linux / FreeBSD / macOS：非 root 时通过 `sudo` 重新拉起自身（透传全部原始参数；**在进入交互前完成提权**，避免交互中途弹密码）。
- Windows：非管理员时弹 UAC 提权重启自身（保留命令行参数）；提权后的新窗口继续交互，结束时提供方向键菜单「退出 / 再执行其他操作」。

---

## 4. 全局界面与交互约定

### 4.1 多语言（中英双语，首版必备）

- **支持语言**：`zh-CN`（简体中文，默认）和 `en`（English），代码结构预留更多语言。
- **实现方式**：所有菜单标题、选项文字、输入提示、按钮/确认文案、警告、错误信息、`--help` 帮助文本、进度和状态输出全部使用 i18n key 查表（如 `t!("menu.main.install")`），严禁在业务逻辑里硬编码中文或英文字符串。
- **默认语言判定顺序**：`--lang <zh-CN|en>` 参数 > 用户上次在交互菜单中保存的语言偏好（存在 `installer.toml` 或用户配置目录）> 系统 locale（依次检查 `LC_ALL`、`LC_MESSAGES`、`LANG`，以 `zh` 开头则用 `zh-CN`，否则用 `en`）。
- **语言切换入口**：主菜单固定有「Language / 语言」项，进入后方向键选择 `简体中文` / `English`，选中立即生效并记住选择，返回主菜单即按新语言渲染。
- **dialoguer 内置文案**：使用自定义 `ColorfulTheme` 覆盖 `select_prompt`、`confirm_prompt`、`input_prompt` 等带文案的样式，或保证所有提示词本身由 i18n 提供，避免中英混杂。

### 4.2 方向键选择组件（与 Pro installer 一致）

- 依赖栈与 EasyTier Pro installer 完全一致：`dialoguer` 0.12 + `console` + `colored` + `indicatif`。
- 主题复用 Pro installer `src/style.rs` 的 `dialoguer_theme()` 设计：
  - `active_item_prefix`：绿色 `● `
  - `inactive_item_prefix`：暗色 `○ `
- 组件映射规则：
  - **单选菜单**：`dialoguer::Select::with_theme(&dialoguer_theme()).with_prompt(...).items(...).default(...)`，↑/↓（或 j/k）移动，Enter 确认。
  - **多选（如一次挑选多个网络启停）**：`dialoguer::MultiSelect`（空格勾选、Enter 确认）。
  - **确认**：`dialoguer::Confirm`（默认高亮推荐项，左右或 y/n 选择，Enter 确认）。
  - **普通文本输入**：`dialoguer::Input`（带默认值 `default(...)` 时直接回车采用默认值，提示里用本地化的「默认: …」展示）。
  - **密码输入**：`dialoguer::Password`（不回显；需要确认两次时使用 `.with_confirmation(确认提示, 不一致提示)`）。
- **「返回上级 / 取消」的实现**：每个非顶层菜单把「返回上级菜单 / Back」或「取消 / Cancel」**作为最后一个可选列表项**（高亮可用方向键选到）。不在规格中承诺 dialoguer `Select` 原生支持 Esc 返回（`Select::interact()` 默认不处理 Esc 为返回）；`Ctrl+C` 在提问阶段直接退出程序。
- **状态输出符号**（沿用 Pro installer `style.rs`）：成功 `✓`（绿）、信息 `→`（青）、警告 `!`（黄）、失败 `✗`（红）。下方 ASCII 示意图为静态排版效果；真实终端里选中项以绿色 `●` 高亮，未选中项显示 `○`。

### 4.3 其他通用约定

1. **密码/密钥安全**：确认页只显示前 2 位 + `***`（长度小于 4 位则全打码）。写出的 `.toml` 权限为 Unix `0600`、Windows 关继承 ACL 仅 Administrators / SYSTEM 可读。
2. **密钥不进入服务命令行**：密钥写进 `config/*.toml`，不写进服务启动参数；`installer.toml` 只存路径/服务名/管理的文件名列表/安装渠道/上次安装包 SHA256/语言偏好，不存密钥明文。
3. **中断处理**：
   - 提问阶段按 `Ctrl+C`：直接退出，不改任何文件。
   - 执行安装/升级/回滚阶段：忽略 `SIGINT` / `SIGHUP`（防止通过 EasyTier 虚拟网 SSH 升级时断连中断），直到完成或回滚后才恢复；Windows 控制台断连也不中断。
4. **下载体验**：显示来源地址、目标版本、文件大小；TTY 下用 `indicatif` 进度条原地刷新，非 TTY 每 10 MiB 打一行；支持 HTTP Range 断点续传（最多重试 5 次）；下载后强制校验 `SHA256SUMS`，不匹配删除坏包并报错。
5. **代理**：默认直连 GitHub；菜单提供「网络/代理设置」，可设 `--gh-proxy <前缀>` 或环境变量 `GH_PROXY`，并提示「安装包与校验清单都将从该代理下载，请确认信任此代理」。GitHub API 失败时给出方向键菜单：重试 / 设置代理 / 手动输入版本 tag / 取消。

---

## 5. 阶段一：启动自检（在联网下载前完成）

### 5.1 自检内容

1. **系统与平台**：OS（Linux / macOS / Windows / FreeBSD）、架构、init/服务系统（systemd / OpenRC / launchd / Windows Service / FreeBSD rc.d）。
   - **支持范围**：Linux（x86_64、aarch64、armv7/aarch32、riscv64、loongarch64、ppc64le）、macOS（x86_64、aarch64）、Windows 10+（x86_64，32 位通用 exe）、**FreeBSD x86_64**。
   - 不在支持范围内的平台/架构（OpenWrt、MIPS/MIPSEL、FreeBSD aarch64 等无官方 release 包的组合）：明确打印本地化提示「当前系统/架构暂不支持本安装器（列出支持范围），未做任何修改。」并退出（退出码 `1`）。
2. **安装目录检查**：是否可写、剩余空间 ≥ 200 MB；Linux/macOS/FreeBSD 路径若含空白字符，提示更换目录（避免服务参数转义问题）。
3. **已有 EasyTier 探测**（全渠道探测）：
   - a. 本工具记录 `<安装目录>/installer.toml`。
   - b. 系统服务：默认目标服务名 `easytier-core`，同时扫描名字含 `easytier` 的其他服务（`easytier`、`easytier@*`、`easytier-gui` 等），读取可执行路径与启动参数。
   - c. 旧脚本安装：`easytier@.service`、`/etc/init.d/easytier`、`/usr/sbin/easytier-core` 软链、`config/*.conf`。
   - d. 桌面版（GUI）：如 `/Applications/EasyTier.app`、Windows 下 GUI 安装目录或其 `easytier` 服务，单独标记为「桌面版（GUI）安装」。
   - e. `PATH` 中已有的 `easytier-core` / `easytier-cli`，打印路径和 `--version`。
4. **运行中的网络实例**：服务在跑时尝试用 `easytier-cli node` / `peer`（只读 RPC）查询运行实例名和虚拟 IP；查不到就只解析配置文件。

### 5.2 自检结果与主菜单模板（中文 / 英文对照）

中文界面：

```text
============================================================
  EasyTier 一键安装器 v0.2.0
============================================================
→ 正在检查当前环境……

  系统环境：Linux x86_64（systemd）
  安装目录：/opt/easytier（可用空间 12.4 GB）
  已有安装：未检测到
  目标服务：easytier-core（未占用）
  当前语言：简体中文

请选择操作（↑/↓ 移动，Enter 确认）：
  ● 安装 EasyTier（注册为系统服务）
  ○ 仅下载并解压程序文件（不注册系统服务）
  ○ Language / 语言（切换为 English）
  ○ 网络 / 下载代理设置
  ○ 退出
```

English UI (rendered after switching language):

```text
============================================================
  EasyTier One-Click Installer v0.2.0
============================================================
→ Checking local environment...

  System: Linux x86_64 (systemd)
  Install dir: /opt/easytier (12.4 GB available)
  Existing install: Not detected
  Target service: easytier-core (available)
  Language: English

Select an action (↑/↓ to move, Enter to confirm):
  ● Install EasyTier (register as a system service)
  ○ Download and extract binaries only (no system service)
  ○ Language / 语言 (Switch to 简体中文)
  ○ Network / download proxy settings
  ○ Exit
```

已有安装时主菜单选项示例（中文）：

```text
  已有安装：EasyTier v2.7.1（来源：系统服务 easytier，非本安装器安装）
  服务状态：正在运行（开机自启：是）
  运行中网络：
    - home-net       10.144.144.1/24    密钥：ab***
    - office-net     DHCP（自动分配）     密钥：xy***

! 检测到的现有服务不是由本安装器创建的，未经你确认不会修改或删除它。

请选择操作（↑/↓ 移动，Enter 确认）：
  ● 升级 / 切换版本（接管此服务，保留并迁移现有配置）
  ○ 管理网络配置（接管后新增 / 修改 / 启停 / 删除网络）
  ○ 保留现有服务不动，另装一个独立实例（新目录、新服务名）
  ○ 卸载 / 清理现有服务（仅处理明确列出的对象）
  ○ Language / 语言
  ○ 网络 / 下载代理设置
  ○ 退出
```

> 若同时检测到多个安装来源（如 GUI + 旧脚本），先用方向键菜单让用户选「本次要操作哪一个安装」，每项标明来源、版本、服务名和路径。

---

## 6. 阶段二：版本渠道与下载源选择

进入会用到程序包的动作后，先展示版本渠道方向键菜单，**确认后才下载 zip**。

```text
请选择要安装的版本渠道：
  ● 正式版 Release（最新稳定版，当前为 v2.7.2）
  ○ Nightly 每日构建版（滚动 tag: nightly，包含最新改动，可能不稳定）
  ○ 测试版 Pre-release（GitHub 最近发布的测试版本列表）
  ○ 手动指定版本号 / tag（例如 v2.7.1 或 v2.6.4）
  ○ 使用自定义下载地址 / 本地 zip 包（离线或内网测试用）
  ○ 返回上级菜单
```

**各分支规则**：

- **正式版**：请求 `<releases>/latest/download/SHA256SUMS`（或经 `--gh-proxy`）解析最新稳定版 `X.Y.Z`，确认 `SHA256SUMS` 中存在当前平台 zip。
- **Nightly**：请求 `https://api.github.com/repos/EasyTier/EasyTier/releases/tags/nightly`（API 不通且配了代理时回退直接取 `<releases>/download/nightly/SHA256SUMS`），获取资产与 `updated_at`。
  - 下载 URL 固定为 `<releases>/download/nightly/<zip文件名>`，**不能拼成 `download/vX.Y.Z`**。
  - `installer.toml` 记录渠道 `nightly`、包内版本（如 `2.7.2`）和本次 zip 的 SHA256。升级时若远端 zip 的 SHA256 与上次安装记录一致，提示「当前 Nightly 与远端最近构建一致」，方向键选「仍然重新安装 / 返回」。
- **Pre-release 列表**：请求 `GET /repos/EasyTier/EasyTier/releases?per_page=20`，过滤 `draft == false && prerelease == true` 且 `tag_name != "nightly"`，最多取最近 10 个，用方向键列表展示（每项含 tag 与发布日期，最后一项为「返回」）：
  ```text
  最近的测试版（Pre-release）：
    ● v2.7.1    发布于 2026-11-16
    ○ v2.7.0    发布于 2026-10-06
    ○ 返回
  ```
  选中后先取该 tag 的 `SHA256SUMS` 确认有当前平台包；低于 `v2.7.0` 提示不支持并返回该列表。
- **手动指定**：输入 `2.7.2` 自动补 `v` 为 `v2.7.2`；非 `vX.Y.Z` 的自定义 tag 走按 tag 查 `SHA256SUMS` 逻辑。
- **本地 zip / 自定义 URL**：本地路径解压后递归找到 `easytier-core` 并用 `--version` 验证；自定义 URL 若无 SHA256 可用，用 `Confirm`（默认否）确认「无法验证完整性，是否继续？」。

### 6.2 无 `SHA256SUMS` 的兜底

若所选 release 没有 `SHA256SUMS`，不直接失败退出，弹出方向键选择（默认第二项）：

```text
! 该版本（vX.Y.Z）暂未提供 SHA256SUMS 校验文件。
请选择：
  ○ 下载并跳过哈希校验（存在安全风险）
  ● 换用其他版本（推荐）
```

---

## 7. 主流程 A：全新安装（含「仅下载文件」与「并存安装」）

### 7.1 安装方式、目录与服务名

1. 选「安装系统服务」：
   - 询问安装目录（`Input` 带默认值 `/opt/easytier` 或 Windows `%ProgramFiles%\EasyTier`）。
   - **默认服务名直接使用 `easytier-core`，普通流程不单独询问**。
   - 自检发现 `easytier-core` 已被其他安装占用时，立即弹出方向键菜单：
     - `● 接管该服务并升级（先备份其配置）`
     - `○ 保留它，换个服务名并存安装（自动建议 easytier-core-2）`
     - `○ 返回上级菜单`
2. 选「仅下载并解压程序文件」：只问目标目录，不问服务名、不问网络；完成后打印路径与手动运行示例，并提示以后可用 `uninstall --install-dir <目录>` 清理。

### 7.2 配置来源选择（仅注册系统服务时询问）

```text
这台设备要如何加入网络？（支持配置多个本地网络）
  ● 现在配置本地网络（可一次配置一个或多个，之后随时可再加）
  ○ 交给配置中心管理（填写 config-server 地址）
  ○ 暂时不配置任何网络（只安装并启动空载服务，之后随时添加）
```

- **配置本地网络**：进入「网络表单」（8.2），保存一个后用 `Select` 询问：
  ```text
  ✓ 已添加网络「home-net」（尚未写入磁盘）。
  ● 完成，按当前配置继续安装
  ○ 继续添加另一个本地网络
  ```
- **配置中心**：输入完整 `--config-server` URL；URL 含 token/query 时确认清单打码。用 `Select` 询问是否同时添加本地网络（默认「暂不添加，避免重复」）。若本地网络与配置中心下发的网络同名或虚拟 IP 冲突，给出警告并要求确认。

### 7.3 全新安装确认清单模板

```text
==================== 请确认以下安装信息 ====================
  语言 / Language：简体中文（zh-CN）
  版本渠道：正式版 Release（v2.7.2）
  安装位置：/opt/easytier
  系统服务：easytier-core（开机自启：是）
  本地网络（共 2 个）：
    1. home-net      IPv4: 10.144.1.5/24     密钥: tr***   初始节点: 无（留空）
    2. office-net    IPv4: DHCP 自动分配      密钥: of***   初始节点: tcp://192.0.2.10:11010
  高级选项：均为默认（监听器 11010~11012 默认组，无子网路由）
  配置中心：未启用
  命令软链：将创建/更新 /usr/local/bin/easytier-core、easytier-cli（若已有同名文件属于其他安装则保留并提示）
==========================================================
```

随后弹出 `Confirm`（默认是）：「确认开始下载并安装吗？」（选否返回上一步修改）。

执行顺序（全部成功才提交记录）：
1. 下载 zip 到 `<安装目录>/.easytier-installer-XXXX` 并校验 SHA256、解压，递归定位 `easytier-core` / `easytier-cli`。
2. 用新解压出的 `easytier-core --check-config --config-file` 预检所有即将写入的 `.toml`；不过则清理临时目录退出，系统零改动。
3. 备份旧目录（若有）→ 原子替换文件就位 → 写入 `config/<UUID>.toml`（权限 `0600`）。
4. 注册/更新系统服务（`--daemon --disable-env-parsing --config-dir <dir>/config`）→ 启动并观察 **6 秒**存活。
5. 任何一步失败执行完整回滚（恢复原二进制、原配置、原服务注册），并打印本地化回滚结果。

---

## 8. 阶段三：已有安装的处理与多网络管理

### 8.1 遇到已有非本工具服务的处理分支

只要检测到目标服务名 `easytier-core` 或默认目录已有安装，**在下载前**进入本分支：

- **情况 A：本安装器自己装的**（有 `installer.toml`）
  - 主菜单显示当前版本、渠道、服务名、网络数量，提供「升级/切换渠道」「管理网络」「卸载」「退出」等方向键项。
- **情况 B：系统已有名为 `easytier-core`（或用户指定的服务名）的服务，但不是本工具记录的**
  - 先展示该服务真实信息：二进制路径、启动参数、配置文件位置、运行状态。
  - 方向键四选一（默认第 1 项或取消项按安全性设计，这里默认第 1 项但执行前还有二次确认）：
    1. **接管并升级（推荐）**：说明将把现有配置转换/保留到 `<安装目录>/config/` 下的多网络 `.toml`，重新注册服务 `easytier-core`，原配置和旧二进制备份到 `<安装目录>/backup-<时间戳>/`。用户确认后才执行「备份 → 转换并 `--check-config` 预检 → 下载/替换 → 重注册 → 启动检查」；预检失败则原服务原样不动。
    2. **保留它，另装独立实例**：强制换服务名（默认建议 `easytier-core-2`）和安装目录（默认建议 `/opt/easytier2`），全程不碰原服务。若新网络 `listeners` 与现有服务冲突，启动检查会报错并回滚或提示调整 listeners。
    3. **先卸载原服务再全新安装**：列出将注销的服务和删除的文件；**配置先备份到 `/root/easytier-config-backup-<时间戳>/`（或用户 home）**，用户二次确认后才执行。
    4. **取消，什么都不动**。
- **情况 C：遇到旧脚本留下的 `easytier` / `easytier@.service` 或 GUI 的 `easytier` 服务**
  - 因为本工具默认服务名是 `easytier-core`，**普通安装不会与它们撞名**，不会无故报「服务已存在」。
  - 若用户在主菜单主动选择管理/接管旧脚本服务：走旧 `.conf` → 新 `.toml` 转换流程（修正 `foreign_network_whitelist` → `relay_network_whitelist` 键名，保留原 `.conf` 备份），停止并注销旧 `easytier@.service` 模板实例后再注册 `easytier-core`。
  - 若检测到 GUI 的 `easytier` 服务且用户想动它：明确警告「接管后 GUI 可能无法管理」，需二次确认；默认高亮「保留 GUI 不动」。

### 8.2 单个网络的新增 / 编辑表单（基本 4 项 + 高级默认跳过）

所有新增/编辑网络共用这个表单。**只强制问 4 项基本参数，初始节点可留空，高级选项默认跳过。**

#### 新增网络时的交互顺序

1. **虚拟 IPv4 分配方式**（`Select`，默认第 1 项）：
   ```text
   请选择虚拟 IPv4 分配方式：
     ● DHCP 自动分配（dhcp = true）
     ○ 手动指定静态 IPv4（CIDR，例如 10.144.144.2/24）
   ```
   选「手动指定」再用 `Input` 输入静态 IPv4 CIDR（校验必须是合法 IPv4 CIDR）。
2. **网络名称**（`Input`）：
   - 提示：`请输入网络名称（network_name）`
   - 校验非空、无控制字符；若本次安装内已存在同名网络，提示重名并询问是否仍要继续（默认建议换一个便于区分的名字）。
3. **网络密码**（`Password` 带二次确认）：
   - 提示：`请输入网络密码（network_secret，输入不显示）`
   - 确认提示：`请再次输入网络密码确认`
   - 两次不一致时提示重新输入，不允许空密码意外跳过（若用户确需空密码需明确确认）。
4. **初始节点（peer，可留空）**（`Input`，**无默认值，直接回车即为空**）：
   - 提示：`初始节点地址（可留空直接回车；多个地址用空格分隔，例如 tcp://192.0.2.10:11010 udp://192.0.2.11:11010）`
   - **绝不预填 `tcp://public.easytier.cn:11010` 或任何其他公共节点**。
   - 对用户输入的每个 token 校验是否为带合法 scheme（`tcp://`、`udp://`、`wg://`、`ws://`、`wss://`、`quic://` 等 EasyTier 支持的格式）或合法 `IP:端口`（裸 `IP:端口` 自动补 `tcp://` 前缀并提示已补全）；解析失败的地址逐条指出并要求修正或重输。
5. **高级选项**（`Select`，**默认第 1 项「跳过，使用默认配置」**）：
   ```text
   高级选项（监听器 listeners、子网路由 proxy_network 等）
     ● 跳过，使用默认配置（推荐）
     ○ 配置高级选项（监听器 / 子网路由）
   ```
   - **选「跳过」**：直接使用默认 `listeners`（见下）且不配置 `proxy_network`。
   - **选「配置高级选项」**后进入两个子项（各自也可单独跳过）：
     - **监听器 listeners**：用 `Select` 选：
       - `● 使用默认监听器（tcp/udp 11010、wg/ws 11011、quic/wss 11012）`
       - `○ 自定义监听地址列表（空格分隔多个，例如 tcp://0.0.0.0:11010 udp://0.0.0.0:11010）`
       - `○ 不监听任何入站连接（纯客户端模式，listeners = []）`
       选自定义时输入空格分隔的监听 URL，校验协议与端口格式。说明里注明：默认基础端口 11010 展开后各协议端口为 11010/11011/11012（及可选 faketcp 11013）。
     - **子网路由 proxy_network**：`Input` 输入要宣告的 IPv4/IPv6 CIDR（可多个空格分隔，例如 `192.168.10.0/24 10.10.0.0/16`），**直接回车留空即不宣告子网路由**。每个 CIDR 校验合法后写入 `[[proxy_network]] cidr = "..."`。

#### 编辑已有网络时的入口

先展示该网络当前的**基本参数摘要**（名称、DHCP/静态 IPv4、密钥脱敏、初始节点列表）和**高级参数摘要**（listeners 条数、proxy_network 列表），然后用 `Select` 让用户选本次改什么：

```text
当前网络「home-net」配置摘要：
  IPv4：DHCP 自动分配    密钥：ab***    初始节点：无（留空）
  高级选项：默认监听器（6 项）    子网路由：未配置

请选择要修改的内容：
  ● 修改基本参数（IPv4 / 网络名 / 密码 / 初始节点）
  ○ 配置高级选项（listeners / 子网路由）
  ○ 不修改，直接完成
```

- **只改基本参数时绝不重置高级选项**：在内存中基于原 TOML 文档（保留用户手写的额外键和注释，优先用 `toml_edit` 这类保留格式的编辑器）只覆盖基本字段，原有 `listeners`、`proxy_network`、`[flags]` 自定义值等原样保留。
- 修改 `network_name` 时同步更新顶层 `instance_name` 与 `[network_identity].network_name`，**不改 `instance_id` 和文件名**。

#### 生成的 TOML 规则（第 6 点反馈：全部参数显式列出）

- 文件名 `config/<instance_id>.toml`，顶层写 `instance_id = "<同一 UUID>"`、`instance_name = "<网络名>"`、`dhcp = true|false`；静态时写 `ipv4 = "..."`，DHCP 时把 `ipv4` 以注释示例写出。
- `[network_identity]` 下写 `network_name`、`network_secret`。
- **初始节点非空**：按顺序写多个 `[[peer]]` 块（每块含一行 `uri = "..."`）；**初始节点留空**：不写有效 `[[peer]]`，保留注释说明 `# 初始节点默认为空（未配置 peer，不主动连接任何初始节点）`，需要时取消注释示例即可。
- **完整默认模板**：把当前 EasyTier 版本的所有配置参数（包括 `mapped_listeners`、`exit_nodes`、IPv6 相关字段以及 `[flags]` 下全部默认字段）**全部显式写出**，并配中文/英文注释说明每个参数的含义和默认值。模板详见 **附录 A**（该模板已用 EasyTier `--check-config` 实测通过）。
- **写前校验**：保存前用目标版本的 `easytier-core --check-config --config-file` 校验该文件，通过才视为有效。

> **重要权衡（请评审者知情确认）**：显式列出所有参数默认值后，**用户 TOML 里固化的旧默认值不会随未来 EasyTier 新版本修改默认值而自动变化**（例如未来某版本把默认 `mtu` 从 1380 改为 1400，老配置里显式写的 `mtu = 1380` 仍是 1380）。
> 为此在升级流程（8.4）中提供明确选项：「保留现有显式配置（默认）」或「查看并合并新版本的参数默认值变更」。

### 8.3 网络管理二级菜单（方案 A：单服务 + `config/*.toml`）

入口：主菜单「管理网络配置」。用方向键列表展示每个网络（直接作为可选项，**不再让用户先记编号再输入**）：

```text
==================== 管理网络 ====================
服务：easytier-core（运行中）   配置目录：/opt/easytier/config

请选择要执行的操作（↑/↓ 移动，Enter 确认）：
  ● 新增网络
  ○ 修改网络「home-net」   10.144.144.1/24   peer: 无
  ○ 停用网络「home-net」（移入 config-disabled/）
  ○ 修改网络「office-net」 DHCP              peer: 1 个
  ○ 启用网络「test-net」（当前在 config-disabled/，已停用）
  ○ 删除某个网络…（进入子菜单选择目标）
  ○ 配置 / 取消配置中心（config-server）
  ○ 查看实时组网状态（easytier-cli node / peer）
  ○ 返回主菜单
```

实现上：主操作菜单选「修改/停用/启用/删除某个网络」后，进入对应的**网络对象选择子菜单**（列出该操作适用的网络，用方向键选目标），比在一张表里混排操作+网络更清晰，也不用手输编号。

**方案 A 下各操作的精确行为**：

- **目录划分**：启用目录 `<安装目录>/config/*.toml`；停用目录 `<安装目录>/config-disabled/*.toml`。停用 = 移到 `config-disabled/`，启用 = 移回 `config/`。
- **生效方式（重启粒度不隐瞒）**：改动后需**重启系统服务 `easytier-core`** 才生效。确认前提示：
  ```text
  ! 本次变更将重启 EasyTier 服务「easytier-core」使配置生效：
    当前正在运行的其他本地网络也会短暂重连（通常 1～3 秒内恢复）。
  ```
  并提供「先保存到磁盘，暂不重启服务」选项（`Select` 选「立即重启生效」或「暂不重启，稍后统一生效」）。退出网络管理菜单回到主菜单时，若有未生效变更，提示「有 N 项网络变更尚未生效，是否现在重启服务？」。
- **空网络处理**：变更后 `config/` 为空且未配配置中心时，默认保持服务运行（`--daemon` 空载不连任何网络），方便以后加网络；用户也可选择顺便停止服务。
- **删除网络**：默认移动到 `<安装目录>/backup/config-removed-<时间戳>/` 归档并告知路径；另提供「彻底删除（不保留备份）」选项，需二次确认。
- **配置文件兼容**：installer 新建/接管的文件命名为 `<instance_id>.toml`；用户自己放进 `config/` 的其他命名 `.toml` 不改文件名、不改 `instance_id`，只改对应内容字段并保留未知字段与注释。
- **配置中心管理**：显示当前 `--config-server`（token 脱敏），支持「添加/更换」或「移除」，修改后备份并更新服务参数、重启验证。

### 8.4 升级 / 切换版本渠道流程

1. 非本工具服务先走 8.1 的接管确认与配置转换预检。
2. 显示当前版本与渠道（例如「当前：v2.7.1（Pre-release 渠道）」）。
3. 进入第 6 章方向键渠道菜单选目标版本（Release / Nightly / Pre-release / 手动 tag / 本地包）。
4. 询问网络配置与默认值处理（两个独立选择，或先选「仅保留配置升级」默认项）：
   - 选择一：`● 保留现有全部网络配置，只升级程序文件` / `○ 顺便进入网络管理调整配置（之后一起执行）`。
   - 选择二（因显式写出全部默认值而新增）：`● 保留当前 TOML 中已写出的所有参数值（默认）` / `○ 检查新版 EasyTier 默认参数变化（仅提示差异，逐项确认是否采用新默认值，用户手动改过的值不覆盖）`。
5. **打印确认清单**：旧版本 → 新版本（含渠道）、安装目录、服务名 `easytier-core`、网络列表、参数默认值是否变动。确认后才下载。
6. **执行与回滚**：
   - 下载、SHA256 校验、解压到同文件系统临时目录。
   - **旧服务保持运行不中断**，用新版本二进制对所有现有 `.toml` 执行 `--check-config` 预检；若新版不兼容现有配置，报错并给出「进入网络管理修改后再升级 / 取消升级」两个方向键选项，旧服务完全未动。
   - 忽略中断信号 → 原子替换二进制 → 重启服务观察 6 秒 → 更新 `installer.toml`。
   - 失败自动恢复旧二进制、旧配置、旧服务注册并启动旧服务。

---

## 9. 主流程 C：卸载流程

### 9.1 交互式卸载入口与确认

用户在主菜单选「卸载 EasyTier」后，若存在多个安装来源，先用方向键选要卸载的对象（本安装器实例 / 某旧服务 / 仅下载目录）。

```text
==================== 卸载确认 ====================
你即将卸载的是：
  来源：本安装器安装
  服务：easytier-core（当前正在运行，卸载后将停止并注销开机自启）
  程序目录：/opt/easytier
  涉及本地网络配置（2 个）：
    - home-net（10.144.144.1/24）
    - office-net（DHCP）
  其他不属于本次卸载的对象（如 GUI 桌面版的 easytier 服务、旧脚本 easytier@ 实例）不会被触碰。

请选择卸载方式：
  ● 卸载程序和服务，备份保留网络配置（稍后重装可恢复）
  ○ 完全清除：卸载服务并删除所有网络配置（不可恢复）
  ○ 取消
```

- **保留配置**：停止并注销 `easytier-core`（`easytier-cli service --name easytier-core uninstall`；FreeBSD 同时核对 `/usr/local/etc/rc.d/easytier-core` 已移除、`service easytier-core stop` 已执行），把 `config` 和 `config-disabled` 移到 `/root/easytier-config-backup-<时间戳>/`（或当前用户 home）并打印路径；删除本安装目录下的二进制、installer 自身和临时文件；仅当 `/usr/local/bin/easytier-core`、`easytier-cli` 软链确实指向本安装目录时才删除。目录里若只剩不认识的文件则保留目录并打印清单，绝不盲目 `rm -rf`。
- **完全清除**：再用 `Confirm`（默认否）二次确认「确定永久删除全部网络配置备份吗？」确认后才删配置。
- **Windows**：被占用的 exe / 驱动文件注册重启删除（`MoveFileExW`），并提示「部分文件已安排在下次重启时删除」。

---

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

## 11. 错误消息规范（替换英文报错）

所有用户可见错误遵循当前语言的统一格式（中文示例）：

```text
✗ 出错：安装前检查发现默认服务名已被占用
  原因：系统中已存在名为「easytier-core」的服务，但它不是本安装器注册的。
  当前状态：尚未下载任何文件，原有服务和配置均未改动。
  接下来你可以选择：
    ● 返回主菜单处理该服务（接管 / 并存 / 卸载）
    ○ 重试
    ○ 退出
```

- 非交互模式（或选「退出」后）把建议写成可直接复制的命令示例（例如 `--takeover` 或 `--service-name easytier-core-2`），而不是只甩一句英文让用户自己敲卸载命令。
- **禁止行为**：
  - 禁止下载前不查服务占用、下载完才报错。
  - 交互模式下禁止只丢文字建议而不提供可选择的处理菜单。
  - 禁止把 Rust `anyhow` 英文调用链直接糊给用户（底层链保留在 debug 日志文件，用户可加 `--verbose` 查看）。

---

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
5. **并发保护**：运行时对 `<安装目录>/.installer.lock` 加排他文件锁（Unix `flock` / Windows 锁文件），已有另一个实例在跑时立即提示并退出。
6. **事务安全**：所有 TOML 先生成临时文件并 `--check-config` 通过，再原子替换落盘；任何中途失败走 Undo 回滚。
7. **显式默认值固化说明**：生成配置包含全部 `[flags]` 默认值，便于用户直接编辑；跨大版本升级时按 8.4 提供默认值差异提示。

---

## 13. 验收测试矩阵（实现完成后必须逐项实测）

| 场景 | 环境 | 验收标准 |
| --- | --- | --- |
| 方向键菜单与密码输入 | 所有平台 | 全程只按 ↑/↓/Enter（及 y/n）即可完成安装、加网、升级、卸载，无任何要求输入编号的选择题；密码不回显、二次确认有效；Esc 不被误当返回（用菜单里的返回项） |
| 多语言与切换 | Debian 12 / macOS | `LC_ALL=zh_CN.UTF-8` 自动中文、`LANG=C`/`en_US.UTF-8` 自动英文；`--lang en` 覆盖系统语言；主菜单 Language 项切换后所有菜单、表单、确认清单、报错、`--help` 全部切到对应语言，无硬编码残留 |
| 初始节点留空 | Debian 12 | 添加网络时初始节点直接回车留空：生成的 TOML 无有效 `[[peer]]`，`--check-config` 通过，服务启动正常监听且 `easytier-cli peer` 无异常主动外连；填入 2 个 peer 时生成两个 `[[peer]]` |
| 基本 + 高级表单 | Debian 12 | 新增网络只问 4 项基本参数，高级默认跳过即生成默认 listeners 和空 proxy_network；进高级改 listeners 和子网路由后 TOML 生效；**编辑基本参数（如改密码）后已配好的自定义 listeners、proxy_network 和其他手写字段原样保留** |
| 完整默认 TOML 模板 | 各平台 | 附录 A 模板原样通过 `easytier-core --check-config`；用户手动取消注释 `ipv4`、增删 `[[peer]]`/`[[proxy_network]]`、改 `[flags]` 后均可正常加载并保留 |
| 全平台默认服务名 `easytier-core` | Debian 12（预装 GUI 或旧 `easytier` 服务） | 机器上已有名为 `easytier` 的服务时，直接运行 installer 默认安装服务 `easytier-core` **不撞名、不报错、不动旧服务**；macOS 上 `easytier-core` 服务不与 GUI `easytier`/`easytier-gui` 混淆 |
| 非本工具 `easytier-core` 冲突预检 | Debian 12 | 先用 `easytier-cli service --name easytier-core ... install` 手动注册同名服务；不带参数运行 installer：**在下载前**检出并给出方向键接管/并存/卸载/取消选项，选并存自动用新服务名且原服务全程未停 |
| 多网络管理（方案 A） | Debian 12 | 新增第 3 个网络；单独停用第 2 个（移到 `config-disabled/`）；启用回来；「保存暂不重启」时运行中实例不变，退出管理菜单提示重启；删除时归档目录有备份 |
| Release / Nightly / Pre-release 切换 | Debian 12 | 三个渠道分别安装成功，Nightly 下载 URL 用 `nightly` tag 且 zip 名匹配 `SHA256SUMS`，`status` 渠道显示正确 |
| 旧 `script/install.sh` 接管 | Debian 12 | 识别 `easytier@.service`，转换 `.conf` 并修正 `foreign_network_whitelist` 键，备份原 `.conf`，注销旧模板服务后由 `easytier-core` 跑多 `.toml` |
| **FreeBSD 实机全流程** | PVE 现有 VMID `118`（若未装系统则用其挂载的 FreeBSD 14.1 ISO 安装，或新建 FreeBSD 13.2/14.x VM） | 原生构建/运行的 FreeBSD x86_64 installer 二进制：交互安装 Release → 检查 `/usr/local/etc/rc.d/easytier-core` 生成、`service easytier-core status` 正常、开机自启开启、重启后自启恢复 → 添加第二个网络 → 升级 → 卸载后 rc.d 脚本与服务清除干净。若新建 PVE VM，登录方式和凭据写入 PVE 节点注释 |
| 失败自动回滚 | Debian 12 / FreeBSD | 构造启动后 1 秒退出的本地测试包升级，自动恢复旧二进制与旧配置并启动成功 |
| 虚拟 IP 断线续装 | 两台互连 VM | 通过 EasyTier 虚拟 IP SSH 执行升级，升级导致虚拟网断开，安装进程仍完成不中断 |
| 卸载（保留配置 vs 完全清除） | Debian / Alpine / Windows 11 / macOS / FreeBSD | 保留配置时备份目录可找回全部 `.toml`；完全清除需二次确认；Windows 被占用文件注册重启删除并提示 |
| 非交互子命令回归 | Linux / FreeBSD 容器或主机 | `install --network a --network-secret s1 --network b --network-secret s2 --peer tcp://192.0.2.1:11010 -y` 一次配出双网络且 peer 正确；`install` 不传 `--peer` 时初始节点为空；非 TTY 裸跑退出码 2 不自动安装 |
| macOS 与 Windows 实机 | `admin@10.144.0.2` 和 `codexdiag@10.147.223.237` | 交互安装（含普通用户 UAC 弹窗路径）、多网络、升级、卸载全流程通过 |

---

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
