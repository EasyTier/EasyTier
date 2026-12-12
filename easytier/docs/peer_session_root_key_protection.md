# EasyTier 信任模型与会话 root key 保护设计（修订稿）

## TL;DR

- **问题**　secure mode 直连使用 Noise XX。服务端在 Msg2 发送会话密钥，直到 Msg3 才认证客户端。SYNC 可能把仍在使用的 root 交给未经授权的握手对端。relay 已在 IK Msg1 核对公钥，两条路径共用会话（第 1、2 节）。
- **方案**　保留 CREATE、JOIN、SYNC。服务端先确认接收者有权取得这把 root。新 root 先留在本次握手中，确认请求新鲜、准入仍有效后才发布。双方成功协商保护模式后，直连和 relay 都禁止旧协议访问该会话（第 3、4 节）。
- **时延目标**　admin 间具备首包证明，或 credential peer 已知可信 admin 公钥时，争取 1 RTT 收到候选 root。首次直连缺少提前认证条件时，走 XX，认证后用加密 Msg4 下发，合计 2 RTT。匹配的 JOIN 无须传 root（第 3 节）。
- **兼容与成本**　正常回滚重启会换 peer ID，按 ID 保护不会挡住新实例的 CREATE。仍需决定是否保留旧端未经认证的 SYNC。保留它就只能保护已升级的会话。预计改动 5～8 个源码文件、数百至约 1000 行生产代码，尚未实现（第 5、6 节）。

本文核对的 `upstream/main` 为 `0d77b453e3b0aaa391bb7503f8b9feaa002d175c`，旧端为 `v2.6.4`（`8428a89d`）。**源码**指这两个版本可直接确认的行为，**推导**指据此得出的影响，**设计**和**估算**均待验证。未做完整攻击复现、互通测试或时延测量。

主线文件默认相对 `easytier-core/src/peers/`，其中 `peer_conn.rs`、`peer_session.rs` 在 `conn/` 下，`peer_ospf_route.rs` 在 `route/` 下。以 `src/` 开头的路径相对 `easytier-core/`。`v2.6.4` 文件相对 `easytier/src/peers/`。Snow 行号对应 `Cargo.lock:9164` 锁定的 `snow 0.10.0` 源码 `src/`。

## 1. 谁可以信任谁

**信任假设**　一个网络只把 `network_secret` 交给完全信任的 admin。任何持有者都有管理该网络凭据的权限。需要受限接入的设备只领取 credential。公共共享节点可以管理自己的网络，通常没有所服务外网的 secret。不能把共享节点的本地权限带到外网。

| 密钥 | 谁持有 | 能证明什么 | 源码依据 |
| --- | --- | --- | --- |
| `network_secret` | 同一网络的 admin | 正确的 HMAC 证明持有该网络的 secret。多个 admin 共享它，单靠 HMAC 无法区分具体节点 | `peer_manager.rs:1221`、`src/instance/management.rs:162`、`context.rs:750`、`v2.6.4 rpc_service.rs:231` |
| credential 私钥 | admin 生成并保存，交给获准的一个或多个 credential peer | 用作 Noise 的 X25519 静态私钥。对端还要确认对应公钥的授权有效 | `credential_manager.rs:376`、`credential_manager.rs:388`、`easytier/src/core.rs:923`、`peer_conn.rs:453` |
| Noise 临时私钥 | 每端为本次握手生成 | 参与建立本次加密通道。单独使用无法证明 admin 身份或 credential 授权 | `peer_conn.rs:851`、Snow `handshakestate.rs:234`、`params/patterns.rs:351` |

**源码**　admin 发布的授权记录包含公钥、权限、过期时间和 `reusable`，没有固定 peer ID。授权证明使用网络 secret 计算 HMAC。没有 secret 的 credential peer 依靠已有的可信路由通告，无法独立验这个 HMAC。首次接触时双方未必都有可信公钥。共享节点从握手得到的外网信息也只有网络名和摘要。见 `easytier-proto/proto/peer_rpc.proto:8`、`credential_manager.rs:564`、`easytier-proto/src/peer_rpc.rs:47`、`peer_ospf_route.rs:979`、`peer_ospf_route.rs:1013`、`peer_conn.rs:1537`。

**源码**　root 是一对节点在一个网络内共享的数据会话密钥。每次 CREATE 用系统随机源生成 32 字节。每个实例按 `(network_name, remote_peer_id)` 保存 `PeerSession`，直连和 relay 使用同一个 `PeerSessionStore`。数据层从 root 按方向和 epoch 派生流量密钥。见 `peer_session.rs:33`、`peer_session.rs:135`、`peer_session.rs:247`、`peer_manager.rs:1088`、`peer_manager.rs:1096`、`src/tunnel/secure_datagram.rs:308`、`src/tunnel/secure_datagram.rs:391`。

**推导**　两台设备共用一份 credential 时，授权和撤销的影响范围覆盖两台设备。协议仅凭同一把私钥无法区分它们。它们仍各有 peer ID 和独立会话。泄露 credential 会损害这份凭据代表的身份，无法由此直接推算历史 root、其他凭据的私钥或网络 secret。某一对节点的 root 泄露会同时影响该会话的直连和 relay 流量，其他节点对有自己的 root。不可复用凭据的活跃 ID 选举仍按现有路由规则处理（`peer_ospf_route.rs:1071`）。

## 2. 直连为什么会提前交出 root

**源码**　设 A 发起连接，B 接受连接。XX 的客户端静态公钥在第三条消息才到达 B（Snow `params/patterns.rs:351`）。

| 顺序 | 主线行为 | 源码依据 |
| --- | --- | --- |
| A → B，Msg1 | A 声明网络、连接 ID、算法、能力和可选 generation。源 peer ID 在包头。B 此时尚未认证 A 的静态身份 | `peer_conn.rs:833`、`peer_conn.rs:1083`、`easytier-proto/proto/peer_rpc.proto:352` |
| B → A，Msg2 | B 先决定会话动作，把该动作返回的 root 填入加密响应并发送 | `peer_conn.rs:1131`、`peer_conn.rs:1149`、`peer_conn.rs:1157` |
| A → B，Msg3 | B 读取 A 的静态公钥，检查绑定，同网时验证身份。跨网还有后续准入判断 | `peer_conn.rs:1174`、`peer_conn.rs:1192`、`peer_conn.rs:1203`、`peer_conn.rs:1208`、`peer_manager.rs:2115` |

**源码**　B 在算法和已有公钥检查通过的前提下，按下面的规则选择动作（`peer_session.rs:125`）。

| B 的有效会话 | A 在 Msg1 提供的 generation | 动作 | B 的 Msg2 与状态变化 |
| --- | --- | --- | --- |
| 无 | 任意 | CREATE | 新建随机 root，先写入共享表再返回新 root（`peer_session.rs:134`、`peer_session.rs:148`、`peer_session.rs:153`） |
| 有 | 存在且相等 | JOIN | 复用对象，省略 root（`peer_session.rs:161`） |
| 有 | 缺失或不等 | SYNC | 返回已有 root 和同步用的 epoch（`peer_session.rs:170`） |

**推导，未做完整攻击复现**　Msg2 的加密能保护链路，握手发起方本身却能读取响应。如果未获授权的主动连接能到达监听端并命中有效会话的 SYNC，后续拒绝 Msg3 也无法收回已交出的 root。该会话受影响期间的数据机密性和真实性都不能再依赖这把密钥。CREATE 还有提前发布候选的问题。被动观察加密握手与作为握手对端收到响应有不同的前提。依据见上表及 `src/tunnel/secure_datagram.rs:391`、`src/tunnel/secure_datagram.rs:690`。

**源码与推导**　relay 的发起方预先取得目标公钥，接收方解开 IK Msg1 后先把发起方静态公钥与该 peer ID 的路由公钥核对，再选择动作并生成 Msg2。只要路由公钥可信，就没有上述 XX 的认证顺序问题。但直连仍可能访问同一把 root，切到 relay 也不会自动换密钥。见 `relay_peer_map.rs:176`、`relay_peer_map.rs:389`、`relay_peer_map.rs:620`、`relay_peer_map.rs:633`、`relay_peer_map.rs:648`、`relay_peer_map.rs:663`。

## 3. 按已有的身份信息选择握手

**设计**　每次发 root 前，B 都要回答两个问题。A 是否证明了自己的身份并通过当前网络的准入？若请求涉及已有会话，认证公钥是否与该网络、该 peer ID 的原绑定一致？仅仅命中可信公钥列表、声明相同 peer ID 或给出相同 generation 都不足以取得已有 root。现有接口分别见 `context.rs:956`、`peer_session.rs:326`、`peer_session.rs:161`。

### 3.1 协商和时延

**设计**　在现有 XX 和 relay IK 的 Msg1 增加可选保护能力，Msg2 明确选择，双方把声明和选择纳入经认证的握手记录。未知版本首先用旧端能解析的 XX 外壳。只有预配置或先前可信协商已确认对端支持时，才使用专用的 admin 首包或直连 IK 格式。选择了保护模式后，字段缺失、证明错误、超时都终止本次握手，不自动重试旧协议。现有消息边界见 `easytier-proto/proto/peer_rpc.proto:352`、`easytier-proto/proto/peer_rpc.proto:375`、`src/packet/mod.rs:108`。

| 场景 | B 发送 root 的最早时点 | 目标时延及后续确认 |
| --- | --- | --- |
| 同网 admin，启用强 secret 的首包证明且准入信息齐全 | XX Msg2 可携带本次 CREATE 的私有候选 | A 在 1 RTT 收到，B 仍等 XX Msg3 验证静态身份和本次确认 |
| credential peer 已知可信 admin 公钥且双方支持直连 IK | B 从 IK Msg1 验证凭据和授权后，Msg2 可携带私有候选 | A 在 1 RTT 收到。改变共享状态前，B 还要收到本次 IK transport 的确认 |
| 首次直连未知公钥，或已有 root 的接收资格尚未核实 | XX Msg2 只给选择和挑战。B 验证 Msg3 后用 transport Msg4 下发 | A 在 2 RTT 收到 |
| 同一保护模式下会话匹配，JOIN | 不下发 root | 沿用 XX 三条消息或 IK 两条消息。单纯命中 relay 缓存无需握手 |

RTT 按 A 与 B 端到端计算，不含底层建连和重试。**1 RTT 衡量 A 收到候选的时间**。A 不能据此认定 B 已经提交。按双向时延相同估算，XX Msg3 抵达 B 约需累计 1.5 RTT。若 A 要等 B 明确确认提交，合计 2 RTT。时延从消息依赖推导，现有调用顺序见 `peer_conn.rs:856`、`peer_conn.rs:917`、`relay_peer_map.rs:309`、`relay_peer_map.rs:424`、`relay_peer_map.rs:677`。

### 3.2 admin 之间提前验证 network secret

**源码**　主线通过 HMAC-SHA256 计算 `secret_proof`，B 在 Msg2、A 在 Msg3 使用。Snow 在 `write_message()` 内生成临时密钥，此时 EasyTier 已编码 protobuf。见 `context.rs:750`、`peer_conn.rs:1113`、`peer_conn.rs:900`、`peer_conn.rs:708`、Snow `handshakestate.rs:240`。

**设计**　仅在管理员明确配置高熵 secret、确认对端能力时启用。A 先让 Snow 生成完整 XX Msg1，再用独立的消息外层携带 HMAC。证明使用独立用途标识，覆盖协议、方向、网络、源 ID、已知目标及完整 Noise Msg1 原始字节，包含实际临时公钥和能力声明。B 按收到的原始字节验证，后续认证消息确认同一组参数与双方实际 ID。这样无需在构造 protobuf 时预取 Snow 临时密钥。

HMAC 证明 A 具备 admin 权限。若当前决策依赖既有静态公钥绑定、Msg3 才有的材料或尚未完成的准入检查，B 推迟到 Msg4。**共享 secret 单独不能授权导出某个已有绑定的 root**。弱口令下明文首包证明有离线猜测风险，默认保留普通 XX 路径。

### 3.3 已知接收方公钥时使用 IK

**源码**　签发接口只返回 credential ID、私钥和到期时间，未提供 admin 静态公钥。直连支持配置目标公钥，relay 已具备 IK 处理逻辑。见 `easytier-proto/proto/api_instance.proto:369`、`peer_conn.rs:824`、`relay_peer_map.rs:389`、Snow `params/patterns.rs:376`。

**设计**　A 从目标专用的 pin 或可信路由取得 B 的公钥。直连 IK 与 relay 分开标识握手用途。B 从 IK Msg1 取得 A 的静态公钥，核对本地签发记录或可信授权、有效期、撤销状态、网络和已有 ID 绑定。X25519 用于密钥协商，不能用公钥验证私钥计算的 HMAC。其他 credential peer 只有拿到可信授权后才具备同样的判断条件。授权缺失时不得靠对方自带的公钥补齐。

### 3.4 其余直连保留 XX

**设计**　B 在 Msg2 说明本次是否需要 Msg4。A 验证 B 的身份依据、协议选择和连接 ID 后发 Msg3。B 完成静态公钥核对、认证和准入后，双方通过 `into_transport_mode()` 使用这次 XX 的传输密钥。B 在加密 Msg4 中返回双方连接 ID、操作、generation、初始 epoch 和该操作需要的 root。A 校验响应属于本次握手后再安装。仅允许 JOIN 省略密钥且沿用原时序。现有 XX 结束位置和可用 API 见 `peer_conn.rs:1174`、Snow `handshakestate.rs:522`、`transportstate.rs:57`、`transportstate.rs:80`。

**设计**　受保护的 SYNC 走这条延后交付路径。A 在收到 B 的实际 ID 后即可查本地会话，在 Msg3 区分“首包没有目标提示”和“本地密码状态已丢失”。前者若能匹配当前会话，就保留原对象、计数器和接收窗口。确需补发已有 root 时，B 只向原绑定身份下发，并且必须确认双方能安全延续原密码状态。任一端丢失状态或无法确认时，双方明确选择重新建立并使用新 root，禁止用旧 root 重置计数。相关现状见 `peer_conn.rs:874`、`peer_session.rs:235`、`src/tunnel/secure_datagram.rs:344`。

**信任边界**　XX 能确认对端持有本次出示的静态私钥。首次连接没有 pin、可信路由或可验证的 secret 时，客户端仍无法独立认定对端是指定 admin。允许首次信任入口的部署必须明确依赖入口配置和拨号路径，只能为通过本地准入的新身份建立新会话。要求核对指定身份时，证据不足就拒绝。公共共享节点按外网准入核对实际身份与原绑定，不用外网摘要代替 admin 证明。见 `peer_conn.rs:779`、`peer_conn.rs:1217`、`foreign_network/mod.rs:904`、`foreign_network/mod.rs:1072`。

## 4. 何时改变共享会话

**设计**　把“允许向本次对端发密钥”和“允许将本次结果投入使用”分开。现有 `upsert_responder_session` 会在选择 CREATE 时写表，`apply_initiator_action` 也会更新已有对象。两侧都要调整（`peer_session.rs:148`、`peer_session.rs:235`）。

1. **只读选择。** 按准入认可的网络和远端 peer ID 记录本次握手看到的会话、绑定公钥、协议标签和本地修订号，包括查无会话的情况。CREATE 的随机 root 和候选对象仅由本次握手持有。此时不设公钥、不刷新旧对象寿命、不修改 epoch，也不向其他连接开放候选。
2. **发出前检查。** 将现有同网、Attached、外网和 private mode 的准入判断与连接登记分开。在发 root 前核对当前授权、身份与预期绑定。对已有 root 必须匹配已认证公钥。没有可信旧绑定时，禁止由新请求补填公钥后取走旧 root。首次升级一律创建新对象和新 root，舍弃可能已交给旧协议的密钥。依据见 `peer_manager.rs:382`、`peer_manager.rs:2119`、`peer_manager.rs:2138`、`foreign_network/mod.rs:1024`、`peer_session.rs:326`。
3. **确认请求新鲜。** 合法 Msg1 也可能重复到达。接收方发出本次新挑战，要求对端在认证响应中确认双方 ID、连接 ID、网络、所选协议和操作。XX 用绑定 Msg2 的 Msg3。IK 若要发布候选、升级标签或改变既有会话，用本次 IK transport 的确认消息。仅凭 Msg1 不改共享状态。已有会话的只读复用无需新增往返。依据见 Snow `params/patterns.rs:351`、`params/patterns.rs:376` 和 `peer_conn.rs:1180`。
4. **条件提交。** 在同一把短时锁下复查授权和预期修订号，原子发布会话、绑定公钥与协议标签。回收重建也必须能识别旧修订。排入发送队列与升级提交按同一顺序检查资格，锁外做网络 I/O。竞争失败、超时或认证失败时丢弃未提交候选，迟到的直连或 relay 结果不得覆盖当前对象。已提交一侧丢失最后的确认时，只允许重新进行受保护的协商。依据见 `peer_session.rs:48`、`peer_session.rs:210`、`relay_peer_map.rs:675`。

**标签语义**　标签表示双方已明确协商保护模式、完成相互认证，本端已成功提交。两端分别在本地提交时设置。只发出能力声明、收到任意证明或完成旧版 IK 都不设置标签。对于提前交付的候选，B 收到 A 的新鲜确认后提交，A 收到 B 对本次提交的认证回执后发布。回执绑定本次握手和最终动作，无须重发候选。延后交付时，B 在提交后发送的加密 Msg4 同时充当回执。任何一端在等待期间都不得把候选当成已提交会话。

**设计**　标签与公钥一起保存在 `PeerSessionStore` 对应的 `(network_name, remote_peer_id)` 条目中。共享节点使用实际获准的外网命名空间。直连、relay 在选择旧协议、交付 root 和提交结果时都检查同一条记录。已保护的 ID 拒绝旧握手，缺少证明不能清除标记。旧缓存和在途旧握手不能引用新 root。只要受保护的对象仍可用，保护就有效。回收前要使旧对象及未完成操作失效，清除标签后也不能恢复原 root。依据见 `peer_manager.rs:1088`、`peer_manager.rs:1096`、`peer_manager.rs:2082`、`peer_session.rs:105`。

**为什么要显式协商**　v2.6.4 的旧 relay 已经验证 IK Msg1 的静态公钥（`v2.6.4 relay_peer_map.rs:543`、`v2.6.4 relay_peer_map.rs:556`）。同一旧节点随后完全可能建立旧 XX 直连。若第一次 IK 认证就打标签，第二次直连会被误拒。旧协议自身的身份认证不能说明对方理解新协议。

**relay 的改动边界**　复用 IK、路由公钥和现有缓存。新版 relay 必须参加能力协商，遵守同一标签和提交检查。匹配复用保留两条消息。若首次创建或换密钥需要新鲜确认和回执，应把额外消息计入提交时延，不能承诺两包完成。旧 relay 仅访问未保护的旧会话，不凭旧首包替换已建立的会话。若要求旧 relay 新建时也确认请求新鲜，可在授权后返回私有候选，等首个能证明收到这把新密钥的认证数据包再发布。旧端没有显式回执，只有反向流量时此方案可能无法完成，须单独验证后再决定是否采用。现有发送及队列放行位置见 `relay_peer_map.rs:656`、`relay_peer_map.rs:675`、`relay_peer_map.rs:685`。

## 5. 为什么按 peer ID 保护可行

### 5.1 版本回滚和断线重连的区别

**源码**　主线每次创建 `PeerManager` 都重新随机分配非零 peer ID。配置中的 `instance_id` 可以保留，peer ID 不跨进程持久化。更新运行时配置沿用当前 ID。v2.6.4 创建 `PeerManager` 时也重新随机分配 ID 和会话表。见 `peer_manager.rs:192`、`peer_manager.rs:888`、`peer_manager.rs:280`、`peer_manager.rs:1392`、`src/instance/tests.rs:694`、`v2.6.4 peer_manager.rs:238`、`v2.6.4 peer_manager.rs:246`。

**推导**　令 A 原先的 ID 为 17，B 按 `(N, 17)` 保护会话。A 回滚版本并重启，得到新 ID 42。B 首次查找 `(N, 42)` 时，即使 `(N, 17)` 还在，也不会命中它。若策略允许旧端且新 ID 没有其他会话，B 选择 CREATE。若回滚的是 B，B 自己的会话表也是空的。旧条目无需提前删除。主线每 60 秒扫描，仍有效且另有引用或空闲不足 60 秒的会话会保留（`peer_session.rs:15`、`peer_session.rs:105`、`peer_manager.rs:2372`）。

**更正**　“已经升级的客户端回滚后会因旧 SYNC 被标签挡住”在上述正常重启路径上不成立。双方都未重启时，手动重连和打洞也不会改变双方支持的协议。按 ID 打标签的兼容代价因此很小。这个判断假定随机 ID 未碰撞、所有新版入口都支持保护模式，且没有按整份 credential 强制禁用旧协议。多设备共用同一 credential 时，各 ID 独立协商（`peer_session.rs:33`、`credential_manager.rs:121`）。

### 5.2 同一实例为什么仍会走 SYNC

**源码**　旧 XX 客户端只有在拨号前拿到 `peer_id_hint` 并命中本地有效会话时，才把 generation 放进 Msg1。没有 hint 不代表客户端丢了会话。旧服务端只要还保留对应会话，收到缺失或不匹配的 generation 就选择 SYNC（`peer_conn.rs:833`、`peer_session.rs:125`、`peer_session.rs:161`、`peer_session.rs:170`）。

| 发起入口 | 传给握手的 hint | 源码依据 |
| --- | --- | --- |
| 手动配置的地址重连 | `None` | `src/connectivity/manual/mod.rs:945` |
| TCP、UDP 打洞 | 两者通过同一适配器传 `None` | `src/connectivity/hole_punch/tcp.rs:165`、`src/connectivity/hole_punch/udp/runtime.rs:282`、`src/connectivity/hole_punch/peer_adapters.rs:105` |
| Attached | `None` | `peer_manager.rs:1627` |
| 已知目标的直连规划 | `Some(dst_peer_id)` | `src/connectivity/direct/mod.rs:944` |
| relay | 已知目标 ID，先查共享表，缓存命中直接复用 | `relay_peer_map.rs:309`、`relay_peer_map.rs:405` |

**推导**　同一个旧客户端断线后仍是 17，旧服务端还留着 `(N, 17)`，手动重连就可能走 SYNC。这解释了旧协议为什么会反复进入提前下发已有 root 的分支。它与回滚后使用新 ID 的 CREATE 并不冲突。实际触发比例没有统计数据。

### 5.3 真正的兼容取舍

**源码**　v2.6.4 从 Msg2 读取 `root_key_32`。JOIN 要求本地有匹配会话，CREATE 和 SYNC 缺少 root 都会返回 `missing root_key`。见 `v2.6.4 peer_conn.rs:942`、`v2.6.4 peer_conn.rs:956`、`v2.6.4 peer_session.rs:167`、`v2.6.4 peer_session.rs:178`。主线仍有同一要求（`peer_session.rs:210`）。

**推导**　旧客户端完整互通、沿用旧 XX 三条消息、认证后才下发已有 root，三者无法同时满足。把已有 root 简单移到 Msg4 会使旧端无法 SYNC。强制改答 JOIN 也无法让缺少会话的客户端恢复。

| 双方版本 | 设计行为 | 保证与代价 |
| --- | --- | --- |
| 新 ↔ 新 | 协商保护模式，首次使用全新 root | 标签覆盖同一 ID 的直连与 relay，不向旧协议下发该 root |
| 旧客户端 → 新服务端，ID 未保护 | 兼容策略可保留旧 CREATE、JOIN、SYNC。CREATE 仍先私有化 | 旧会话仍有未认证 SYNC 的风险。若要求所有会话都受保护，必须拒绝不满足条件的旧请求，可能影响同一实例重连 |
| 新客户端 → 旧服务端 | 在允许旧端且目标 ID 未保护时使用旧 XX | 客户端单方无法改变旧服务端下发 root 的时序 |
| 旧请求涉及受保护 ID | 两条路径都拒绝，保留原状态 | 无法通过省略声明或协议错误回到旧模式 |

**待决策**　建议将“保留未升级节点互通”和“拒绝未认证下发”作为明确的部署选择。兼容模式只能承诺保护已升级会话。若部署要求任何 root 都不得提前下发，旧 XX 的 CREATE 和 SYNC 都必须拒绝。旧端占比、同一实例重连频率与升级节奏决定默认策略，本文没有实测依据替部署者选定默认值。

## 6. 工作范围与验证

**必须做**　扩展能力协商与消息类型，接入第 3 节的身份检查和加密 Msg4。把准入检查移到下发前，私有化候选，给直连和 relay 增加统一的协议标签、条件提交和旧结果隔离。日志和错误信息不得包含 root、私钥或完整证明。涉及的现有接口见 `easytier-proto/proto/peer_rpc.proto:361`、`src/packet/mod.rs:108`、`peer_conn.rs:693`、`peer_session.rs:116`、`peer_manager.rs:382`、`relay_peer_map.rs:648`。

**可以单独设计**　完整的 owner、state ID 和 session ID 仲裁，JOIN 双向持钥证明，按 owner 选择的 relay 四步握手与单向恢复重写，OSPF 路由准入重构，AEAD 与 nonce 生命周期重构，以及完整半开连接状态机。第 4 节中避免迟到提交、确认请求新鲜和限制候选寿命的检查仍然必需。

**估算**　复用现有授权分发和 Snow，不引入证书体系，也不包含上述独立项目，预计涉及 5～8 个源码文件、数百至约 1000 行生产代码，不含测试。没有实现或测量支撑精确下限。此前另一方案在 `git diff --shortstat 6022db72 22e534c6` 中为 28 个文件、增加 7195 行、删除 1397 行，包含测试和其他目标，不能直接比较。

**剩余风险**　`generation` 仍只用于选择分支。不同 CREATE 都可能从 1 开始，双方各自提交不同 root 时，本地修订号检查无法保证两端一致（`peer_session.rs:136`、`peer_session.rs:205`）。丢失发送计数或接收窗口后，身份认证也不能证明继续使用原 root 的 nonce 安全。无法确认安全复用时，停止复用并重新认证换密钥，不能只重置计数（`src/tunnel/secure_datagram.rs:314`、`src/tunnel/secure_datagram.rs:344`）。旧端默认策略、弱口令能否启用首包证明，以及单向 relay 的确认行为仍须在实现前确定。

### 建议验收场景（尚未执行）

| 需要验证的判断 | 通过条件 |
| --- | --- |
| 身份和授权决定可否下发 | 未通过认证、授权已撤销、网络不符、其他有效凭据与原绑定不符时，均不交付受保护 root，原会话不变 |
| 提前收钥不代表提交 | 分别记录收到候选和双方提交的时点。中止握手、重复首包、并发直连与 relay 或迟到确认均不发布过期候选 |
| 升级不影响独立 ID | 两台设备共用 credential，只升级其中一台。该 ID 换 root 并拒绝旧协议，另一台仍按配置互通 |
| 旧 relay 不误打标签 | v2.6.4 先建立 relay，再以同一 ID 走无 hint 的直连，按选定的旧端策略处理 |
| 回滚和重连能区分 | 同实例无 hint 重连且服务端保留会话时观察到旧 SYNC。重启取得新 ID 后首次为 CREATE，旧条目可独立回收 |
| 两条路径保护一致 | 直连升级后切换 relay，反向再测一次。旧缓存不能返回升级后的 root，已匹配 JOIN 无 root，首次未知公钥路径只在认证后交付 |
