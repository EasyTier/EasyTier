# EasyTier 信任模型与会话 root key 保护设计（修订稿）

## TL;DR

- **问题**　secure mode 直连使用 Noise XX。服务端在 Msg2 发送会话密钥，直到 Msg3 才认证客户端。SYNC 可能把仍在使用的 root 交给未经授权的握手对端。relay 已在 IK Msg1 核对公钥，两条路径共用会话（第 1、2 节）。
- **方案 A**　新版直连保留 XX 三条消息，自动用一次性 Noise N 单独加密 Msg2 中的 root。服务端先核对接收公钥的授权和会话原绑定，等 Msg3 证明客户端持有对应私钥后再提交。JOIN 不传 root。relay 保留 IK，和直连共用防降级标签（第 3、4 节）。
- **时延与多 admin**　客户端仍在 1 RTT 收到 CREATE 或 SYNC 的 root。A 签发的 credential 可以直接连接已同步授权的 B，客户端无需预知 B 的公钥。沿用现有 credential 格式和 OSPF 授权分发（第 3.1 节）。
- **兼容与成本**　保留未升级 ID 的旧端互通，旧会话仍有未经认证的 SYNC 风险。首次升级换 root，已升级的 ID 拒绝旧协议。预计涉及 5～7 个文件、300～600 行生产代码，不含测试。方案尚未实现，XX 与 N 组合后的安全性待评审（第 5、6 节）。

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

## 3. 方案 A 只对 XX Msg2 中的 root 额外加密

**设计原则**　新版双方无条件自动保护 root，无需配置。直连保留现有 XX 三步握手，只有 CREATE 和 SYNC 需要用一次性 Noise N 加密 root。JOIN 不传 root。整个连接只维护一套交互式握手状态，不引入 IX，也不增加网络消息。

**已有 root 必须加密给该会话原先绑定且仍然获准的公钥。绝不能直接信任 Msg1 自报的公钥。** 缺少可信的历史绑定时，禁止先补填公钥再交付已有 root。`peer_session.rs:326` 的公钥比较逻辑可以复用，但该方法也会写入空绑定，发出 Msg2 前只做比较，不写入绑定。

### 3.1 多 admin 网络的首次直连

设 admin A 签发 credential 给客户端 C，C 首次直接连接同网的 admin B。

**源码**　A 通过 OSPF 发布带 HMAC 的授权记录。B 用同网 `network_secret` 校验记录，按公钥汇总尚未过期的授权。签发接口返回 credential ID、私钥和到期时间。见 `credential_manager.rs:121`、`credential_manager.rs:564`、`peer_ospf_route.rs:826`、`peer_ospf_route.rs:979`、`peer_ospf_route.rs:1031`、`easytier-proto/proto/api_instance.proto:369`。已有跨 admin 用例见 `easytier/src/tests/credential_tests.rs:2695`、`easytier/src/tests/credential_tests.rs:2749`、`easytier/src/tests/credential_tests.rs:2762`，本次未运行。

**设计**　B 已同步 A 的授权后，C 无需先连接 A，也无需预知 B 的静态公钥。签发时预置特定入口公钥的做法已否决，因为签发者和接入节点可以不同。方案 A 沿用 credential 格式和 OSPF 授权分发。B 尚未取得可信授权时拒绝交付，不能用 C 的声明补齐授权。

```text
C ── XX Msg1（client_static_pubkey）────► B   核对 credential 授权和会话原绑定
C ◄─ XX Msg2（encrypted_root_key）────── B   用获准的 C 公钥加密 root，累计 1 RTT
C ── XX Msg3（原有身份认证）────────────► B   核对实际公钥与 Msg1 一致，复查并提交
```

1. **Msg1**　C 声明自己的 32 字节 X25519 静态公钥。B 在获准网络内查本地签发记录或已验证的 `OspfCredential` 授权，核对有效期、撤销状态和原绑定。任意可信节点公钥、peer ID 或 generation 单独都不能授权 SYNC（`context.rs:956`、`context.rs:964`、`peer_session.rs:161`）。
2. **Msg2**　B 为 CREATE 生成本次握手私有的新 root。SYNC 只读取原绑定会话的 root。两者都按第 3.2 节加密。C 先验证 XX 响应、服务端身份依据及字段组合，成功解密后才发送 Msg3。主线在发送 Msg3 后才验证服务端和处理 root，实现要调整顺序（`peer_conn.rs:879`、`peer_conn.rs:917`、`peer_conn.rs:938`、`peer_conn.rs:961`）。
3. **Msg3**　B 验证 XX、双方连接 ID 和身份，逐字节核对 XX 认证的客户端静态公钥与 Msg1 声明、预期接收公钥一致。全部通过后按第 4 节提交（`peer_conn.rs:1174`、`peer_conn.rs:1180`、`peer_conn.rs:1192`、`peer_conn.rs:1208`）。

**时延推导**　按 C ↔ B 端到端计算，不含底层建连、授权同步和重试。C 在 1 RTT 收到并解密 root。若双向时延相同，B 在约 1.5 RTT 收到 Msg3。C 收到 root 时还不能认定 B 已提交。收发顺序见 `peer_conn.rs:856`、`peer_conn.rs:1157`、`peer_conn.rs:917`。

### 3.2 用一次性 Noise N 加密 32 字节 root

**为什么单独生成临时密钥**　B 先构造 Msg2 protobuf，再编码并调用 Snow 的 `write_message()`（`peer_conn.rs:1140`、`peer_conn.rs:1157`、`peer_conn.rs:708`、`peer_conn.rs:711`）。此时 Snow 才为 XX 生成服务端临时密钥。填充密文字段时该密钥尚未生成，Snow 也没有公开读取临时私钥的常规接口（Snow `handshakestate.rs:36`、`handshakestate.rs:240`）。因此每次封装都使用独立的新临时密钥，不改 Snow，不跨用途复用 XX 临时密钥。

**规范与设计**　使用 Snow 0.10 原生支持的 `Noise_N_25519_ChaChaPoly_SHA256`。在这次单向加密中，B 是发送方，C 是接收方。B 以核准的 C 静态公钥初始化 N，写入一次 32 字节 root。C 用对应静态私钥读取一次。双方随即释放 N 对象，密文直接放进原 XX Msg2。见 [Noise §7.4](https://noiseprotocol.org/noise.html#one-way-handshake-patterns)、[§14](https://noiseprotocol.org/noise.html#security-considerations) 和 Snow `params/patterns.rs:311`、`handshakestate.rs:170`。

**上下文绑定**　双方在 XX 写完或读完 Msg1 后立即保存当时的 `get_handshake_hash()`。B 在构造 Msg2 时已有其余参数，C 从本地状态和通过 XX 校验的 Msg2 取得相同参数。不能用包含密文本身的 Msg2 完成后的哈希来构造这份密文。见 `peer_conn.rs:865`、`peer_conn.rs:1083`、`peer_conn.rs:1117`、`peer_conn.rs:1139`、`peer_conn.rs:1148`、`peer_conn.rs:873`。

双方按相同顺序和无歧义的定长或长度前缀编码，把以下数据作为 N 的 `prologue`。

- 独立的 root 加密用途标识、协议版本和发送方向 B → C。
- XX 完成 Msg1 后的握手哈希、会话所属网络名、C 和 B 的实际 peer ID。
- `a_conn_id`、`b_conn_id`、C 的静态公钥。
- 本次 CREATE 或 SYNC 动作、`b_session_generation` 和 `initial_epoch`。

Snow 将 `prologue` 纳入握手哈希，并用该哈希作为 AEAD 的关联数据。密钥派生和完整性校验分别由 Noise 的 HKDF 和 ChaCha20-Poly1305 完成。上下文不符或标签校验失败时终止握手。见 [Noise §6](https://noiseprotocol.org/noise.html#prologue)、Snow `handshakestate.rs:81`、`symmetricstate.rs:47`、`symmetricstate.rs:108`。

**开销推导**　`encrypted_root_key` 含 32 字节一次性临时公钥、32 字节密文和 16 字节 AEAD 标签，共 80 字节。替代原 32 字节字段后，Msg2 净增约 48 字节，不含 protobuf 编码和能力声明。Msg1 另带 32 字节客户端公钥。见 `src/tunnel/secure_datagram.rs:308`、Snow `handshakestate.rs:242`、`handshakestate.rs:316`、`constants.rs:3`。

### 3.3 能保护什么

**规范**　XX Msg1 的发送方认证等级为 0。B 此时只能确认某把公钥有资格接收 root。即使发出密文，B 也要等 XX Msg3 验证成功才能确认对端持有该私钥。若要求在发送任何密文前就确认持钥，方案 A 不满足该要求。

| 场景 | 在密钥安全、授权和绑定检查正确的前提下，方案 A 的预期结果 |
| --- | --- |
| 只知道 C 的公钥 | 即使能读取外层 XX 响应，也无法解密给 C 的 root |
| 持有另一份有效 credential D | D 的私钥无法解密给 C 的 root |
| D 的公钥与 C 的已有会话绑定不符 | B 拒绝发送该会话的 root，保留原绑定 |
| 重复收到 Msg1 | B 不发布候选，不改写已建立的共享会话 |
| Msg3 认证的公钥与 Msg1 声明不同 | B 拒绝提交并丢弃候选 |

**前向保密边界**　[Noise §7.7](https://noiseprotocol.org/noise.html#payload-security-properties) 将独立 N 的接收方保密性列为等级 2，IX Msg2 为等级 3。单独保存的 N 密文在 C 静态私钥日后泄露时没有接收方前向保密。正常传输还受外层 XX 临时密钥交换保护。**XX 与 N 的组合需要独立安全评审，不能宣称与 IX 密码学等价，也不能直接套用 IX 的等级。**

**身份边界**　N 单独不认证发送方。C 仍按 XX 和已有可信依据验证 B。首次连接没有可信绑定时，不能仅凭能解密 root 认定对方就是指定 admin。新增公钥在 XX Msg1 中明文可见，同一 credential 的连接可能被关联。见 `peer_conn.rs:761`、`peer_conn.rs:779`、[Noise §3](https://noiseprotocol.org/noise.html#message-format) 和 [§7.7](https://noiseprotocol.org/noise.html#payload-security-properties)。

**其他身份**　admin 间保留自动首包 HMAC 和原有 Msg2、Msg3 的 `secret_proof`。网络级证明只用于判断 admin 权限，不能代替会话原绑定或静态私钥证明。新版直连的 CREATE 和 SYNC 同样只发送加密字段。公共共享节点按实际外网准入和原绑定判断，不能用外网摘要替代 admin 证明（`context.rs:750`、`peer_conn.rs:1113`、`peer_conn.rs:900`、`foreign_network/mod.rs:904`、`foreign_network/mod.rs:1072`）。

**实现待核实**　首包 HMAC 属于 admin 身份设计，主线只在后两条消息使用 `secret_proof`。明文首包证明有弱口令离线猜测风险。建议生成高熵随机 secret，在校验时拒绝已知弱值并给出迁移提示。存量弱口令网络需要协调换密钥，单独增加派生计算只能提高猜测成本。

## 4. 何时改变共享会话

**设计**　B 在 Msg2 交付密文，在 Msg3 完成持钥认证后才发布会话。现有 `upsert_responder_session` 在 CREATE 时就更新共享表，`apply_initiator_action` 也会改写已有对象。两侧都要将准备候选和提交分开（`peer_session.rs:148`、`peer_session.rs:235`）。

1. **只读选择。** 按准入认可的网络和远端 peer ID 记录本次握手看到的会话、绑定公钥、协议标签和本地修订号，包括查无会话的情况。CREATE 的随机 root 和候选对象仅由本次握手持有。此时不设公钥、不刷新旧对象寿命、不修改 epoch，也不向其他连接开放候选。
2. **发出前检查。** 将同网、Attached、外网和 private mode 的准入判断与连接登记分开。先核对接收公钥的授权和原绑定，需要 Msg3 才能完成的身份认证留到提交前。首次升级一律准备新对象和新 root，即使 generation 相同也不能沿用旧协议的密钥。依据见 `peer_manager.rs:382`、`peer_manager.rs:2119`、`peer_manager.rs:2138`、`foreign_network/mod.rs:1024`、`peer_session.rs:326`。
3. **处理重复消息。** Msg1 中的连接 ID 和首包内容只能辅助去重。B 收到 Msg1 后才生成 `b_conn_id`，原有 XX Msg3 回显双方连接 ID。即使去重记录丢失，也不能仅凭首包替换 root、重置收发状态或撤销连接。SYNC 缺少 generation 不代表应重置会话（`peer_conn.rs:841`、`peer_conn.rs:1139`、`peer_conn.rs:1185`、`peer_session.rs:170`、`src/tunnel/secure_datagram.rs:344`）。
4. **条件提交。** 在同一把短时锁下复查授权和预期修订号，原子发布会话、绑定公钥与协议标签。回收重建也必须能识别旧修订。排入发送队列与升级提交按同一顺序检查资格，锁外做网络 I/O。竞争失败、超时或认证失败时丢弃未提交候选，迟到的直连或 relay 结果不得覆盖当前对象。依据见 `peer_session.rs:48`、`peer_session.rs:210`、`relay_peer_map.rs:675`。

**标签语义**　双方各自在完成新版认证并成功提交本地会话时设置标签。直连客户端验证 Msg2、按动作处理密钥并成功发送 Msg3 后提交，服务端验证 Msg3 后提交。relay IK 接收方核实新版 Msg1 后在回复时条件提交，发起方验证新版 Msg2 后提交。首包的版本声明本身不能设置标签。两条路径都不另等回执，标签只记录本端已确认的结果。

**设计**　标签与公钥一起保存在 `PeerSessionStore` 对应的 `(network_name, remote_peer_id)` 条目中。共享节点使用实际获准的外网命名空间。直连、relay 在识别版本、交付 root 和提交结果时都检查同一条记录。已保护的 ID 拒绝旧握手，缺少证明不能清除标记。旧缓存和在途旧握手不能引用新 root。只要受保护的对象仍可用，保护就有效。回收前要使旧对象及未完成操作失效，清除标签后也不能恢复原 root。依据见 `peer_manager.rs:1088`、`peer_manager.rs:1096`、`peer_manager.rs:2082`、`peer_session.rs:105`。

**relay 的改动边界**　保留 IK 的两条消息和路由公钥核对，不在 relay 中再封装 N。缓存命中可直接复用。新版 IK 须在认证载荷中标明支持共享会话保护，两端都核对标签、授权和绑定，提交成功后才能放行等待中的业务。旧 IK 不得读取或替换已升级的会话。见 `relay_peer_map.rs:337`、`relay_peer_map.rs:389`、`relay_peer_map.rs:490`、`relay_peer_map.rs:633`、`relay_peer_map.rs:648`、`relay_peer_map.rs:686`。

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

### 5.3 直连字段与旧端兼容

**设计**　保留原 XX 消息类型和字段含义。新版客户端在 Msg1 的 `features` 声明支持方案 A，新版服务端在 Msg2 的 `features` 确认，JOIN 也要确认。两个字段号按 `easytier-proto/proto/peer_rpc.proto:352`、`easytier-proto/proto/peer_rpc.proto:361` 核对，以下仅为拟议扩展。

| 消息 | 新增 protobuf 字段 | 新版双方的规则 |
| --- | --- | --- |
| `PeerConnNoiseMsg1Pb` | `optional bytes client_static_pubkey = 7` | 填写与本次 XX 静态密钥对一致的 32 字节公钥 |
| `PeerConnNoiseMsg2Pb` | `optional bytes encrypted_root_key = 12` | CREATE 和 SYNC 只填该字段，禁止填写 `root_key_32`。JOIN 两个字段都不填 |

**源码与推导**　不得将 80 字节密文放进原 `root_key_32`。v2.6.4 仅接受 32 字节，CREATE 和 SYNC 缺少有效 root 时返回 `missing root_key`，JOIN 则要求本地已有匹配会话（`v2.6.4 peer_conn.rs:945`、`v2.6.4 peer_session.rs:167`、`v2.6.4 peer_session.rs:178`）。旧端先用 XX 读取整条消息，再用 Prost 解码 protobuf。Prost 跳过未知字段，因此可以保留同一首包格式（`v2.6.4 peer_conn.rs:1015`、`v2.6.4 peer_conn.rs:1053`、`v2.6.4 Cargo.lock:6820`、`prost-derive 0.13.5` 的 `src/lib.rs:194`）。

| 直连双方 | 拟议行为 | 兼容边界 |
| --- | --- | --- |
| 新客户端 → 新服务端 | 自动走 XX，按第 3 节用 N 加密 CREATE 或 SYNC 的 root | 首次升级换 root，认证提交后设置标签 |
| 新客户端 → 旧服务端，目标 ID 未升级 | 旧端忽略新增字段，按原 XX 返回 Msg2。新客户端按旧字段处理 | 本次仅建立或复用旧会话，不能记为已升级 |
| 旧客户端 → 新服务端，来源 ID 未升级 | 服务端沿用旧 XX，CREATE 或 SYNC 使用原 `root_key_32`，CREATE 候选在认证后发布 | 旧会话仍存在未经认证的 SYNC 风险 |
| 旧客户端 → 旧服务端 | 沿用原协议 | 安全属性不变 |
| 任一方向遇到已有新版标签的 ID 和旧协议 | 直连与 relay 都拒绝旧协议访问，保留原会话 | 不能清除标签、回写旧结果或交付新版 root |

**推荐**　保留未升级 ID 的旧端互通。旧端完整互通、原三步时序、认证后才下发已有 root，三者不可兼得。要彻底消除未经认证的交付，必须拒绝不满足条件的旧请求。强制回复 JOIN 无法让丢失会话的旧客户端恢复。

### 5.4 防降级与首次接触的边界

**源码与推导**　XX 在 protobuf 解码前就把原始载荷纳入握手哈希，包括旧端忽略的字段。途中修改能力声明或公钥会影响后续认证。原始字节参与校验不代表 Msg1 已通过身份认证。见 `peer_conn.rs:708`、`peer_conn.rs:1049`、Snow `symmetricstate.rs:113`、`symmetricstate.rs:128` 和 [Noise §14](https://noiseprotocol.org/noise.html#security-considerations)。

**设计**　仅当对端没有声明新版、消息符合旧格式且对应 ID 未升级时，才按第 5.3 节处理旧消息。对端声明新版却缺少必需字段，或出现字段冲突、长度不符、解密或认证失败时，立即终止。不得因错误或超时自动重试旧协议。双方在发送密钥、接受响应和提交时都要检查已有标签，包括没有 `peer_id_hint`、直到收到 Msg2 才知道目标 ID 的情况（`peer_conn.rs:873`）。

**首次接触**　没有可信绑定或独立版本依据时，客户端无法仅凭旧格式响应确认对方确实是旧端。服务端也不能仅凭无声明的首包认定对方身份。握手哈希能保护本次交互的一致性，无法消除首次信任的限制。旧 relay 也会认证 IK 首包，只有确认新版语义并完成认证提交后才能打标签，避免误拒同一旧节点随后的 XX 直连（`v2.6.4 relay_peer_map.rs:543`、`v2.6.4 relay_peer_map.rs:556`）。

## 6. 方案取舍、工作范围与验证

### 6.1 为什么选方案 A

**设计判断与估算**　比较的是首次直连时服务端如何保护 credential peer 的 root。三种方案都以客户端在 1 RTT 收到 root 为目标，均未实现或实测。

| 对比项 | A. XX 单独加密 root | B. 完整 IX 兼容封装 | C. 独立签名 |
| --- | --- | --- | --- |
| 保留原有 XX | 是 | 新端切换到 IX | 是 |
| 修改 credential 授权结构 | 不需要 | 不需要 | 通常需要增加验签公钥 |
| Msg1 即完成持钥认证 | 否 | 否 | 是，需可信验签公钥且签名绑定本次首包 |
| 并行维护两套交互式握手状态 | 不需要 | 需要，同时准备 XX 和 IX 首包 | 不需要 |
| 旧版兼容 | 简单，扩展 protobuf | 较复杂，需封装 IX 首包和区分回复 | 简单，扩展 protobuf |
| 生产代码粗估，不含测试 | 300～600 行 | 500～1000 行 | 500～1000 行 |

**推荐 A**　目标是用小补丁限制 root 的接收者。A 保留现有 XX、credential、OSPF 授权分发和 RTT，改动集中在密钥交付和共享会话提交时机。B 需要在兼容旧端的同时处理两种握手。若必须在发出密文前验证持钥，应评估 C 及其验签公钥分发成本。现有模式和凭据结构见 Snow `params/patterns.rs:351`、`params/patterns.rs:381`、`credential_manager.rs:376`、`easytier-proto/proto/peer_rpc.proto:8`。

### 6.2 实现范围

**估算**　方案 A 预计涉及 5～7 个文件，约 300～600 行生产代码，不含测试。以下为预期改动位置，尚未实现验证。

| 文件 | 主要改动 |
| --- | --- |
| `easytier-proto/proto/peer_rpc.proto:352` | 扩展直连字段，标明新版 relay 的共享会话语义 |
| `peer_conn.rs:693` | 处理能力声明、一次性 N 加解密和 Msg3 公钥核对。日志及错误不得包含 root、私钥或完整证明 |
| `peer_session.rs:116` | 只读检查原绑定，私有化候选，原子提交会话和标签，隔离迟到结果 |
| `peer_manager.rs:382` | 将接收公钥的授权检查与认证后的连接登记分开 |
| `relay_peer_map.rs:648` | 保留 IK，统一检查绑定、标签、提交和缓存复用条件 |

**可以单独设计**　完整的 owner、state ID 和 session ID 仲裁，JOIN 双向持钥证明，relay 恢复流程重写，OSPF 路由准入重构，AEAD 与 nonce 生命周期重构，以及完整半开连接状态机。第 4 节中避免重复和迟到提交、限制候选寿命的检查仍然必需。

**剩余风险**　`generation` 仍只用于选择分支。不同 CREATE 都可能从 1 开始，双方各自提交不同 root 时，本地修订号检查无法保证两端一致（`peer_session.rs:136`、`peer_session.rs:205`）。丢失发送计数或接收窗口后，身份认证也不能证明继续使用原 root 的 nonce 安全。无法确认安全复用时，停止复用并重新认证换密钥，不能只重置计数（`src/tunnel/secure_datagram.rs:314`、`src/tunnel/secure_datagram.rs:344`）。

### 6.3 建议验收场景（尚未执行）

| 需要验证的判断 | 通过条件 |
| --- | --- |
| 跨 admin 首次连接 | A 签发 credential，B 同步授权。C 无预置 B 公钥，首次直接连接 B 成功。授权缺失、过期、撤销或网络不符时拒绝交付 |
| 自动保护与消息轮次 | 无需配置。直连 XX 共三条消息，CREATE 和 SYNC 在 Msg2 只带 80 字节加密字段，JOIN 两个密钥字段都不带。relay IK 仍为两条消息 |
| 接收公钥与原绑定一致 | D 的合法公钥不能取得已绑定给 C 的 root。缺失历史绑定也不能补填后 SYNC。Msg3 与 Msg1 公钥不同时丢弃候选 |
| 密文只在本次上下文中有效 | 用错误私钥解密、更改任一绑定字段或损坏 AEAD 标签均失败，不安装 root，不回退旧协议 |
| 新旧双向互通 | 分别与 v2.6.4 互为客户端、服务端，核对第 5.3 节每种字段组合和标签状态 |
| 共享会话不会被旧结果覆盖 | 中止握手、重复首包、并发直连与 relay 或迟到响应均不发布过期候选，不重置已有会话 |
| 升级不影响独立 ID | 两台设备共用 credential，只升级其中一台。该 ID 换 root 并拒绝旧协议，另一台仍用旧协议互通 |
| 旧 relay 不误打标签 | v2.6.4 先建立 relay，再以同一 ID 走无 hint 的旧 XX 直连。旧 IK 不产生新版标签，旧会话可继续 SYNC |
| 回滚和重连能区分 | 同实例无 hint 重连且服务端保留会话时观察到旧 SYNC。重启取得新 ID 后首次为 CREATE，旧条目可独立回收 |
| 两条路径保护一致 | 直连升级后切换 relay，反向再测一次。旧缓存不能返回升级后的 root，缺少证明或握手超时均不能触发降级 |
