# EasyTier 信任模型与会话 root key 保护设计（修订稿）

## TL;DR

- **问题**　secure mode 直连使用 Noise XX。服务端在 Msg2 发送会话密钥，直到 Msg3 才认证客户端。SYNC 可能把仍在使用的 root 交给未经授权的握手对端。relay 已在 IK Msg1 核对公钥，两条路径共用会话（第 1、2 节）。
- **方案**　双方都是新版时，直连和 relay 一律自动保护 root，无需配置。服务端在 Msg1 验明身份和授权，Msg2 直接发 CREATE 的新 root 或 SYNC 的已有 root。匹配的 JOIN 不发 root。旧协议不能访问新版会话（第 3、4 节）。
- **时延目标**　admin 自动发送首包 HMAC，保留 XX 三条消息。credential peer 已知可信 admin 公钥时自动走 IK，保留两条消息。两条路径均为 1 RTT 收到 root，不增加握手消息。首次接触缺少可信公钥又没有其他首包证明时，现有凭据不足以完成这一步（第 3.3 节）。
- **兼容与成本**　正常回滚重启会换 peer ID，按 ID 保护不会挡住新实例的 CREATE。建议保留旧端互通，未升级的旧会话仍有未经认证的 SYNC 风险。预计改动 5～8 个源码文件、数百至约 1000 行生产代码，尚未实现（第 5、6 节）。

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

## 3. 按当前身份信息自动选择握手路径

**设计原则**　新版双方之间的 root 保护无条件生效。实现只根据当前会话和可信身份信息自动决定握手路径与交付时机，不增加配置项，也不需要管理员决定是否保护。

**设计**　每次发 root 前，B 都要回答两个问题。A 是否证明了自己的身份并通过当前网络的准入？若请求涉及已有会话，认证公钥是否与该网络、该 peer ID 的原绑定一致？仅仅命中可信公钥列表、声明相同 peer ID 或给出相同 generation 都不足以取得已有 root。现有接口分别见 `context.rs:956`、`peer_session.rs:326`、`peer_session.rs:161`。

### 3.1 自动分流和时延

**设计**　Msg1 足以核实接收资格时，B 直接用本次 Noise 握手的加密 Msg2 发 root。证明无效、缺少新版必需字段或超时时，终止本次握手，不能据此改走旧协议。版本识别见第 5.3 节。

| 场景 | B 如何处理 Msg1 | Msg2 与握手时序 |
| --- | --- | --- |
| 已有匹配的新版会话 | 按身份和会话绑定检查 JOIN | 不带 root，沿用原时序。relay 缓存命中无需握手 |
| 同网 admin 之间 | 验证 network secret 的 HMAC、网络、ID 与现有身份绑定 | CREATE 或 SYNC 在 Msg2 发 root，A 在 1 RTT 收到。保留 XX 原有 Msg3 |
| credential peer 已知可信 admin 公钥 | 自动走 Noise IK。B 验证 A 的静态公钥、凭据授权和已有绑定 | CREATE 或 SYNC 在 Msg2 发 root，1 RTT 完成两条消息 |
| 首次接触，A 不知道 B 的可信公钥，也没有其他首包证明 | 无法从普通 XX Msg1 认证 A | 不发 root。优先通过原有凭据交付渠道补齐目标公钥，见第 3.3 节 |

RTT 按 A 与 B 端到端计算，不含底层建连和重试。**1 RTT 衡量 A 收到 root 的时间**。按双向时延相同估算，原有 XX Msg3 抵达 B 约需累计 1.5 RTT。时延从消息依赖推导，现有调用顺序见 `peer_conn.rs:856`、`peer_conn.rs:917`、`relay_peer_map.rs:309`、`relay_peer_map.rs:424`、`relay_peer_map.rs:677`。

### 3.2 admin 之间提前验证 network secret

**源码**　主线通过 HMAC-SHA256 计算 `secret_proof`，B 在 Msg2、A 在 Msg3 使用。Snow 在 `write_message()` 内生成临时密钥，此时 EasyTier 已编码 protobuf。见 `context.rs:750`、`peer_conn.rs:1113`、`peer_conn.rs:900`、`peer_conn.rs:708`、Snow `handshakestate.rs:240`。

**设计**　A 持有 `network_secret` 就自动在首包携带证明。A 先让 Snow 生成完整 XX Msg1，再在同一首包中附上 HMAC。证明使用独立用途标识，覆盖协议、方向、网络、源 peer ID、声明的静态公钥、已知目标及完整 Noise Msg1 原始字节，包括实际临时公钥和 `a_conn_id`。B 按收到的原始字节验证。这样无需在构造 protobuf 时预取 Snow 临时密钥。

第 1 节的信任模型把所有持有该网络 secret 的 admin 视为可信。B 据此采信通过 HMAC 认证的 admin 身份声明，核对准入与已有绑定后，在 Msg2 下发 root。SYNC 还要求原绑定属于该 admin 身份，不能用网络级证明代替另一份 credential 的持有证明。B 在原有 Msg3 核实实际静态公钥与声明一致后提交。**这里依赖对 admin 的信任**。共享 secret 的 HMAC 本身无法证明某一台设备独占静态私钥，Msg3 也无法收回已发送的 root（`peer_conn.rs:1192`、`peer_conn.rs:1203`）。

**弱口令风险与实现要求**　明文首包中的 HMAC 会让弱口令面临离线猜测风险。建议在 secret 的生成和校验环节统一处理。新生成的 secret 使用高熵随机值，配置校验拒绝已知弱值并报告迁移原因。代价是现有弱口令网络需要协调换密钥。格式校验无法证明任意人工口令都有足够熵，单独增加口令派生计算也只能提高猜测成本。

把证明放进 IK 加密首包能避免明文暴露证明，代价是依赖可信目标公钥。未知目标和既有弱口令同时存在时，仍需解决首包证明的保密性，不能静默省略证明或降低认证要求。

### 3.3 credential peer 如何在首包证明身份

**源码**　IK 要求发起方 A 事先知道接收方 B 的静态公钥。Snow 缺少这个参数时会返回 `Prerequisite::RemotePublicKey`。relay 先查目标公钥，再构造 IK 发起方。现有 credential 签发接口只返回 credential ID、私钥和到期时间，没有 admin 静态公钥。见 Snow `params/patterns.rs:146`、`builder.rs:213`、`params/patterns.rs:376`，以及 `relay_peer_map.rs:389`、`relay_peer_map.rs:400`、`easytier-proto/proto/api_instance.proto:369`。

**已知目标公钥**　A 从目标专用的 pin 或可信路由取得 B 的公钥后，自动使用 Noise IK。直连 IK 与 relay 分开标识握手用途。B 从 IK Msg1 取得 A 的静态公钥，核对本地签发记录或可信授权、有效期、撤销状态、网络和已有 ID 绑定，验证通过即用 Msg2 交付 root。其他 credential peer 也要有可信授权依据。见 `context.rs:900`、`relay_peer_map.rs:620`、`relay_peer_map.rs:632`、`peer_session.rs:326`。

**首次接触没有可信目标公钥**　把 A 的公钥放进 Msg1 无法补齐 B 的公钥。现有 X25519 credential 用于密钥协商，没有提供签名和验签机制。仅出示公钥也不能证明持有私钥。普通 XX 要到 Msg3 才向 B 证明 A 的静态身份。即使改用首包携带两个公钥的 Noise IX，首包也只有 A 的临时公钥和静态公钥，不能让 B 在回复前确认私钥持有权。见 `credential_manager.rs:10`、`credential_manager.rs:376`、`peer_conn.rs:1192`、Snow `params/patterns.rs:351`、`params/patterns.rs:381`。

**推导**　如果 B 已有 A 经授权的签名公钥，就能在回复前验证 A 对本次 Msg1 的签名。这条路需要补充签名凭据和可信绑定，与现有 IK 的前提不同。

**设计建议，尚未实现**　优先在可信渠道交付 credential 时一并提供目标入口与对应公钥，复用现有 pin 读取逻辑。连接签发节点以外的入口时，必须取得该入口自己的可信公钥。这样首次连接也能自动走两条消息的 IK，无需新增握手消息。只有旧 credential 和地址、没有可信绑定的节点无法直接使用这个方案。在取得可信公钥前，不能承诺仅凭现有凭据首次连接成功，也不能向未认证的客户端下发 root。

**信任边界**　公共共享节点按外网准入核对实际身份与原绑定，不用外网摘要代替 admin 证明。需要核对指定身份时，证据不足就拒绝。见 `peer_conn.rs:779`、`peer_conn.rs:1217`、`foreign_network/mod.rs:904`、`foreign_network/mod.rs:1072`。

## 4. 何时改变共享会话

**设计**　Msg1 验证通过并完成下发前的准入检查后，B 在 Msg2 发 root。共享会话的写入还要避免重复提交和并发覆盖。现有 `upsert_responder_session` 会在选择 CREATE 时写表，`apply_initiator_action` 也会更新已有对象。两侧都要调整（`peer_session.rs:148`、`peer_session.rs:235`）。

1. **只读选择。** 按准入认可的网络和远端 peer ID 记录本次握手看到的会话、绑定公钥、协议标签和本地修订号，包括查无会话的情况。CREATE 的随机 root 和候选对象仅由本次握手持有。此时不设公钥、不刷新旧对象寿命、不修改 epoch，也不向其他连接开放候选。
2. **发出前检查。** 将现有同网、Attached、外网和 private mode 的准入判断与连接登记分开。在发 root 前核对当前授权、身份与预期绑定。已有 root 只发给第 3 节核实的原绑定身份。没有可信旧绑定时，禁止由新请求补填公钥后取走旧 root。首次升级一律创建新对象和新 root，舍弃可能已交给旧协议的密钥。依据见 `peer_manager.rs:382`、`peer_manager.rs:2119`、`peer_manager.rs:2138`、`foreign_network/mod.rs:1024`、`peer_session.rs:326`。
3. **处理重复消息。** 同一身份的同一握手重复到达时，按已认证的连接 ID 和首包内容识别重复请求。去重记录过期或丢失后，单靠这些字段无法判断请求是否来过。因此即使去重未命中，也不能仅凭首包替换当前 root、重置收发状态或撤销连接。SYNC 读取已有 root，不能把缺少 generation 当作重置会话的命令。见 `peer_session.rs:170`、`src/tunnel/secure_datagram.rs:344`。
4. **条件提交。** 在同一把短时锁下复查授权和预期修订号，原子发布会话、绑定公钥与协议标签。回收重建也必须能识别旧修订。排入发送队列与升级提交按同一顺序检查资格，锁外做网络 I/O。竞争失败、超时或认证失败时丢弃未提交候选，迟到的直连或 relay 结果不得覆盖当前对象。依据见 `peer_session.rs:48`、`peer_session.rs:210`、`relay_peer_map.rs:675`。

**首包绑定能证明什么**　A 生成临时密钥和 `a_conn_id`，B 收到并验证 Msg1，随后才生成 `b_conn_id`。若同一份 Msg1 因网络重复投递再次到达，临时公钥、连接 ID 和证明都原样不变，验证仍可通过。绑定这些字段能防止替换，无法单独证明 B 第一次收到它，也无法证明 A 已收到 B 的响应。XX 原有 Msg3 会回显 B 的连接 ID，IK 到 Msg2 就结束。这里用重复处理和条件提交保护状态，不为此延迟 Msg2 或增加握手消息。依据见 `peer_conn.rs:841`、`peer_conn.rs:1139`、`peer_conn.rs:1185`、`relay_peer_map.rs:409`、`relay_peer_map.rs:665`、Snow `params/patterns.rs:376`。

**标签语义**　标签记录该 ID 已通过新版身份认证并在本端提交。两端各自在提交时设置。XX 发起方验证 Msg2 并发出原有 Msg3，接收方验证 Msg3 后提交。IK 接收方核实 Msg1 并在回复 Msg2 时条件提交，发起方验证 Msg2 后提交。两条路径都不另等回执。标签记录认证结果，首包的版本声明本身不能设置标签。

**设计**　标签与公钥一起保存在 `PeerSessionStore` 对应的 `(network_name, remote_peer_id)` 条目中。共享节点使用实际获准的外网命名空间。直连、relay 在识别版本、交付 root 和提交结果时都检查同一条记录。已保护的 ID 拒绝旧握手，缺少证明不能清除标记。旧缓存和在途旧握手不能引用新 root。只要受保护的对象仍可用，保护就有效。回收前要使旧对象及未完成操作失效，清除标签后也不能恢复原 root。依据见 `peer_manager.rs:1088`、`peer_manager.rs:1096`、`peer_manager.rs:2082`、`peer_session.rs:105`。

**relay 的改动边界**　复用现有 IK、路由公钥和会话缓存，保持两条握手消息。直连与 relay 共用标签和提交检查，只有当前有效会话才能放行队列中的业务。现有发送及队列放行位置见 `relay_peer_map.rs:656`、`relay_peer_map.rs:675`、`relay_peer_map.rs:685`。

## 5. 为什么按 peer ID 保护可行

### 5.1 版本回滚和断线重连的区别

**源码**　主线每次创建 `PeerManager` 都重新随机分配非零 peer ID。配置中的 `instance_id` 可以保留，peer ID 不跨进程持久化。更新运行时配置沿用当前 ID。v2.6.4 创建 `PeerManager` 时也重新随机分配 ID 和会话表。见 `peer_manager.rs:192`、`peer_manager.rs:888`、`peer_manager.rs:280`、`peer_manager.rs:1392`、`src/instance/tests.rs:694`、`v2.6.4 peer_manager.rs:238`、`v2.6.4 peer_manager.rs:246`。

**推导**　令 A 原先的 ID 为 17，B 按 `(N, 17)` 保护会话。A 回滚版本并重启，得到新 ID 42。B 首次查找 `(N, 42)` 时，即使 `(N, 17)` 还在，也不会命中它。新 ID 没有其他会话时，B 选择 CREATE。若回滚的是 B，B 自己的会话表也是空的。旧条目无需提前删除。主线每 60 秒扫描，仍有效且另有引用或空闲不足 60 秒的会话会保留（`peer_session.rs:15`、`peer_session.rs:105`、`peer_manager.rs:2372`）。

**更正**　“已经升级的客户端回滚后会因旧 SYNC 被标签挡住”在上述正常重启路径上不成立。双方都未重启时，手动重连和打洞也不会改变双方支持的协议。按 ID 打标签的兼容代价因此很小。这个判断假定随机 ID 未碰撞，所有新版入口都遵守同一规则。多设备共用同一 credential 时，各 ID 独立记录标签（`peer_session.rs:33`、`credential_manager.rs:121`）。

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

### 5.3 旧端版本兼容

**推荐**　保留尚未升级的 ID 与旧端互通，旧协议只能访问旧会话。首次成功使用新版协议时更换 root 并记录标签。新版双方始终按第 3 节处理，产品不提供改变这一行为的配置项。

**源码**　v2.6.4 从 Msg2 读取 `root_key_32`。JOIN 要求本地有匹配会话，CREATE 和 SYNC 缺少 root 都会返回 `missing root_key`。见 `v2.6.4 peer_conn.rs:942`、`v2.6.4 peer_conn.rs:956`、`v2.6.4 peer_session.rs:167`、`v2.6.4 peer_session.rs:178`。主线仍有同一要求（`peer_session.rs:210`）。

**推导**　旧端完整互通、原三步时序、认证后才下发已有 root，三者不可兼得。旧 XX 的 Msg1 没有新证明，Msg2 省略 root 会使旧端无法 SYNC。强制改答 JOIN 也无法让缺少会话的客户端恢复。

**版本识别**　直连与 relay 都把协议版本绑定到认证过的握手记录。v2.6.4 的旧 relay 已经验证 IK Msg1 的静态公钥（`v2.6.4 relay_peer_map.rs:543`、`v2.6.4 relay_peer_map.rs:556`）。若仅凭 IK 认证就打新版标签，同一旧节点随后建立旧 XX 直连会被误拒。未通过新版身份验证的请求不能取得新版 root。

| 双方版本 | 设计行为 | 保证与代价 |
| --- | --- | --- |
| 新 ↔ 新 | 自动验证首包，首次建立新版会话使用全新 root | 标签覆盖同一 ID 的直连与 relay，旧协议无法访问新版 root |
| 旧客户端 → 新服务端，ID 从未升级 | 沿用旧 CREATE、JOIN、SYNC，CREATE 的候选先私有化 | 旧会话仍有未经认证的 SYNC 泄露窗口 |
| 新客户端 → 旧服务端，目标 ID 从未升级 | 识别到旧端后使用原有直连 XX 或 relay IK | 客户端单方无法改变旧服务端下发 root 的时序 |
| 旧请求涉及已有新版标签的 ID | 两条路径都拒绝，保留原状态 | 省略证明不能清除标签 |

**取舍**　保留互通可以让旧端在同一实例内重连，也保留了旧会话的风险。要彻底消除所有未认证下发，必须拒绝不满足条件的旧 XX 请求，旧端的 CREATE 和 SYNC 会受影响。停止兼容旧版本属于产品发布决策。

**待验证**　兼容表描述目标。旧直连只认识 XX。首次拨号尚不知对端版本时，新增证明和直连 IK 的首包封装必须兼顾旧端解析，不能假定旧 XX 能直接读取 IK，也不能把超时当成版本证据。需要用 v2.6.4 验证首包互通。现有消息边界见 `peer_conn.rs:820`、`easytier-proto/proto/peer_rpc.proto:352`、`easytier-proto/proto/peer_rpc.proto:375`、`src/packet/mod.rs:108`。

## 6. 工作范围与验证

**必须做**　把版本和身份信息绑定到原有握手，自动处理首包 HMAC 和直连 IK。将准入检查移到 Msg2 下发前，私有化 CREATE 候选，给直连和 relay 增加统一的协议标签、重复请求处理、条件提交和旧结果隔离。保持原有消息轮次。日志和错误信息不得包含 root、私钥或完整证明。涉及的现有接口见 `easytier-proto/proto/peer_rpc.proto:361`、`src/packet/mod.rs:108`、`peer_conn.rs:693`、`peer_session.rs:116`、`peer_manager.rs:382`、`relay_peer_map.rs:648`。

**可以单独设计**　完整的 owner、state ID 和 session ID 仲裁，JOIN 双向持钥证明，relay 恢复流程重写，OSPF 路由准入重构，AEAD 与 nonce 生命周期重构，以及完整半开连接状态机。第 4 节中避免重复和迟到提交、限制候选寿命的检查仍然必需。

**估算**　复用现有授权分发和 Snow，不引入证书体系，也不包含上述独立项目，预计涉及 5～8 个源码文件、数百至约 1000 行生产代码，不含测试。没有实现或测量支撑精确下限。此前另一方案在 `git diff --shortstat 6022db72 22e534c6` 中为 28 个文件、增加 7195 行、删除 1397 行，包含测试和其他目标，不能直接比较。

**剩余风险**　`generation` 仍只用于选择分支。不同 CREATE 都可能从 1 开始，双方各自提交不同 root 时，本地修订号检查无法保证两端一致（`peer_session.rs:136`、`peer_session.rs:205`）。丢失发送计数或接收窗口后，身份认证也不能证明继续使用原 root 的 nonce 安全。无法确认安全复用时，停止复用并重新认证换密钥，不能只重置计数（`src/tunnel/secure_datagram.rs:314`、`src/tunnel/secure_datagram.rs:344`）。实现仍需解决弱口令的首包证明风险、旧凭据首次接触时的可信目标公钥来源和未知版本的首包兼容问题。

### 建议验收场景（尚未执行）

| 需要验证的判断 | 通过条件 |
| --- | --- |
| 身份和授权决定可否下发 | 未通过认证、授权已撤销、网络不符、其他有效凭据与原绑定不符时，均不交付受保护 root，原会话不变 |
| 自动保护与消息轮次 | 不增加配置。admin 的 XX 共三条消息，已知可信目标公钥的 credential peer 使用两条消息的 IK。两者均在 Msg2 收到 CREATE 或 SYNC 的 root，JOIN 无 root |
| 首次接触缺少可信目标公钥 | 仅持有旧 credential 和地址时，不把自报公钥当成持钥证明。通过可信渠道补齐目标公钥后，首次连接自动使用 IK |
| 共享会话不会被旧结果覆盖 | 中止握手、重复首包、并发直连与 relay 或迟到响应均不发布过期候选，不重置已有会话 |
| 升级不影响独立 ID | 两台设备共用 credential，只升级其中一台。该 ID 换 root 并拒绝旧协议，另一台仍用旧协议互通 |
| 旧 relay 不误打标签 | v2.6.4 先建立 relay，再以同一 ID 走无 hint 的旧 XX 直连。旧 IK 不产生新版标签，旧会话可继续 SYNC |
| 回滚和重连能区分 | 同实例无 hint 重连且服务端保留会话时观察到旧 SYNC。重启取得新 ID 后首次为 CREATE，旧条目可独立回收 |
| 两条路径保护一致 | 直连升级后切换 relay，反向再测一次。旧缓存不能返回升级后的 root，缺少证明或握手超时均不能触发降级 |
