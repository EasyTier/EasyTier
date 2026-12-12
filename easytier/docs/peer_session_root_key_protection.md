# EasyTier 信任模型与会话 root key 保护设计（修订稿）

## TL;DR

- **问题**　secure mode 直连使用 Noise XX。服务端在 Msg2 发送会话密钥，直到 Msg3 才认证客户端。SYNC 可能把仍在使用的 root 交给未经授权的握手对端。relay 已在 IK Msg1 核对公钥，两条路径共用会话（第 1、2 节）。
- **方案 A**　admin 和 credential peer 共用 XX 三步直连。Msg1 声明静态公钥，不增加 secret 证明。Msg2 用一次性 Noise N 加密 root。CREATE 只交付未生效候选，SYNC 只交付给仍获授权的原绑定公钥，JOIN 不传 root。服务端验证 Msg3 后才提交。relay 保留 IK，和直连共用防降级标签（第 3、4 节）。
- **时延与多 admin**　客户端仍在 1 RTT 收到 CREATE 或 SYNC 的 root。A 签发的 credential 可以直接连接已同步授权的 B，客户端无需预知 B 的公钥。沿用现有 credential 格式和 OSPF 授权分发（第 3.1 节）。
- **兼容与成本**　保留未升级 ID 的旧端互通，旧会话仍有未经认证的 SYNC 风险。首次升级换 root，已升级的 ID 拒绝旧协议。按第 6 节的实现拆分，估算涉及 8 个生产文件、400～700 行生产代码，另有 450～800 行测试。方案尚未实现，XX 与 N 组合后的安全性待评审。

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

**源码**　B 按下表选择动作。直连在选择动作时传给 `upsert_responder_session` 的远端公钥是 `None`，公钥检查直接返回。B 到 Msg3 才拿到客户端静态公钥并实际核对绑定，此时 Msg2 已发出（`peer_conn.rs:1131`、`peer_conn.rs:1136`、`peer_session.rs:125`、`peer_session.rs:159`、`peer_session.rs:330`、`peer_conn.rs:1157`、`peer_conn.rs:1192`、`peer_conn.rs:1203`）。

| B 的有效会话 | A 在 Msg1 提供的 generation | 动作 | B 的 Msg2 与状态变化 |
| --- | --- | --- | --- |
| 无 | 任意 | CREATE | 新建随机 root，先写入共享表再返回新 root（`peer_session.rs:134`、`peer_session.rs:148`、`peer_session.rs:153`） |
| 有 | 存在且相等 | JOIN | 复用对象，省略 root（`peer_session.rs:161`） |
| 有 | 缺失或不等 | SYNC | 返回已有 root 和同步用的 epoch（`peer_session.rs:170`） |

**推导，未做完整攻击复现**　Msg2 的加密能保护链路，握手发起方本身却能读取响应。如果未获授权的主动连接能到达监听端并命中有效会话的 SYNC，后续拒绝 Msg3 也无法收回已交出的 root。该会话受影响期间的数据机密性和真实性都不能再依赖这把密钥。CREATE 还有提前发布候选的问题。被动观察加密握手与作为握手对端收到响应有不同的前提。依据见上表及 `src/tunnel/secure_datagram.rs:391`、`src/tunnel/secure_datagram.rs:690`。

**源码与推导**　relay 的发起方预先取得目标公钥，接收方解开 IK Msg1 后先把发起方静态公钥与该 peer ID 的路由公钥核对，再选择动作并生成 Msg2。只要路由公钥可信，就没有上述 XX 的认证顺序问题。但直连仍可能访问同一把 root，切到 relay 也不会自动换密钥。见 `relay_peer_map.rs:176`、`relay_peer_map.rs:389`、`relay_peer_map.rs:620`、`relay_peer_map.rs:633`、`relay_peer_map.rs:648`、`relay_peer_map.rs:663`。

## 3. 方案 A 只对 XX Msg2 中的 root 额外加密

**设计原则**　新版双方无条件自动保护 root，无需配置。直连保留现有 XX 三步握手，只有 CREATE 和 SYNC 需要用一次性 Noise N 加密 root。JOIN 不传 root。整个连接只维护一套交互式握手状态，不引入 IX，也不增加网络消息。

**已有 root 必须加密给该会话原先绑定且仍然获准的公钥。** 新版把原绑定检查前移到发送 Msg2 之前。B 只读比较 Msg1 的声明与原绑定，缺少可信原绑定或公钥不一致时拒绝 SYNC。`peer_session.rs:326` 的比较逻辑可以复用，但该方法会补填空绑定，不能在此处调用写入路径（`peer_session.rs:340`、`v2.6.4 peer_session.rs:296`）。

### 3.1 admin 和 credential peer 共用的直连流程

**设计**　客户端 C 可以是 admin 或 credential peer，服务端 B 是同网 admin。两类客户端使用相同的消息、加密方式、绑定检查和提交时机。区别仅在 B 验证 Msg3 时采用的身份依据，无需为 admin 增加协议分支。

```text
C ── XX Msg1（client_static_pubkey）────► B   声明静态公钥，不带 secret_proof
C ◄─ XX Msg2（encrypted_root_key）────── B   按动作核对接收资格，CREATE 或 SYNC 加密交付
C ── XX Msg3（原有身份认证）────────────► B   确认持钥，核对身份、授权和原绑定后提交
```

1. **Msg1**　C 在原有字段之外只新增自己的 32 字节 X25519 静态公钥。B 按网络名和远端 peer ID 只读查找会话。首包不证明 C 持有私钥，也不决定其角色（`easytier-proto/proto/peer_rpc.proto:352`、`peer_conn.rs:1083`、`peer_session.rs:33`）。
2. **Msg2**　B 核对当前可用的授权依据。CREATE 没有旧会话可比，即使 C 的公钥尚未知，也只能加密交付本次握手独有、未生效的候选。SYNC 必须先确认当前授权和原绑定，证据不足就拒绝交付已有 root。JOIN 不发 root。C 验证 XX 响应、服务端身份依据及字段组合，需要 root 时成功解密后才发送 Msg3。主线在发送 Msg3 后才验证服务端和处理 root，实现要调整顺序（`peer_conn.rs:879`、`peer_conn.rs:917`、`peer_conn.rs:938`、`peer_conn.rs:961`）。
3. **Msg3**　B 验证 XX 和双方连接 ID，核对 XX 认证的静态公钥与 Msg1 声明、公钥原绑定（如有）一致，再按下表确认身份。准入和第 4 节的提交检查全部通过后，B 才发布会话（`peer_conn.rs:1174`、`peer_conn.rs:1180`、`peer_conn.rs:1192`、`peer_conn.rs:1208`）。

| C 的身份 | B 在 Msg3 核实的依据 | 可复用的源码 |
| --- | --- | --- |
| admin | 用当前 `network_secret` 验证握手哈希的 HMAC，要求得到 `NetworkSecretConfirmed`。仅有证明字段不能确认 admin 权限 | `peer_conn.rs:753`、`peer_conn.rs:807`、`context.rs:913`、`v2.6.4 peer_conn.rs:718` |
| credential peer | 用 XX 认证的公钥查本地签发记录或 OSPF 同步的 `OspfCredential` 授权，复查有效期和撤销状态 | `context.rs:956`、`context.rs:964`、`credential_manager.rs:398`、`credential_manager.rs:583`、`peer_ospf_route.rs:1031`、`peer_ospf_route.rs:1836`、`v2.6.4 peer_ospf_route.rs:553` |

**会话归属**　同网 admin 共享 `network_secret`，HMAC 只能确认网络级权限。root 属于 `(network_name, remote_peer_id)` 对应的会话。另一台 admin 即使持有同一 secret，使用不同公钥请求该会话的 root 时，B 也必须拒绝。这样能在 admin 完全互信的前提下保持会话归属一致。

**SYNC 的授权依据**　B 在 Msg2 前只能使用已有的可信信息，例如仍有效的 admin 节点授权或 credential 授权。OSPF 的 `OspfNode` 能提供已知 admin 的公钥，`OspfCredential` 表示凭据授权。B 还要核对会话原绑定。仅匹配 peer ID、generation 或某个可信公钥都不够。即使预计 Msg3 会带来有效的 HMAC，也不能据此提前交付原 root（`peer_ospf_route.rs:1018`、`peer_ospf_route.rs:1050`、`context.rs:471`、`peer_session.rs:161`）。

**兼容性推导**　admin 重装换钥并重建 `PeerManager` 时会重新随机分配 peer ID。新 ID 未命中会话就走 CREATE，无需为换钥放宽 SYNC。重新分配 ID 的条件是实例重建。若 ID 未变，公钥变化仍按绑定不一致处理（`peer_manager.rs:888`、`v2.6.4 peer_manager.rs:238`、`peer_session.rs:134`，见第 5.1 节）。

**多 admin，源码**　另一台 admin A 向 C 签发 credential，通过 OSPF 发布带 HMAC 的授权记录。B 用同网 `network_secret` 校验记录，按公钥汇总尚未过期的授权。签发接口返回 credential ID、私钥和到期时间。见 `credential_manager.rs:121`、`credential_manager.rs:564`、`peer_ospf_route.rs:826`、`peer_ospf_route.rs:979`、`peer_ospf_route.rs:1031`、`easytier-proto/proto/api_instance.proto:369`。已有跨 admin 用例见 `easytier/src/tests/credential_tests.rs:2695`、`easytier/src/tests/credential_tests.rs:2749`、`easytier/src/tests/credential_tests.rs:2762`，本次未运行。

**设计**　B 已同步 A 的授权后，C 可直接连接 B，无需先连接 A 或预知 B 的静态公钥。签发者和接入节点可以不同，因此不在 credential 中预置特定入口公钥。沿用现有 credential 格式和 OSPF 授权分发。授权尚未同步时，C 的声明不能补齐授权，B 不得提交该 credential 的候选或交付已有 root。

**时延推导**　按 C ↔ B 端到端计算，不含底层建连、授权同步和重试。C 在 1 RTT 收到并解密 root。若双向时延相同，B 在约 1.5 RTT 收到 Msg3。C 收到 root 时还不能认定 B 已提交。收发顺序见 `peer_conn.rs:856`、`peer_conn.rs:1157`、`peer_conn.rs:917`。

### 3.2 用一次性 Noise N 加密 32 字节 root

**为什么单独生成临时密钥**　B 先构造 Msg2 protobuf，再编码并调用 Snow 的 `write_message()`（`peer_conn.rs:1140`、`peer_conn.rs:1157`、`peer_conn.rs:708`、`peer_conn.rs:711`）。此时 Snow 才为 XX 生成服务端临时密钥。填充密文字段时该密钥尚未生成，Snow 也没有公开读取临时私钥的常规接口（Snow `handshakestate.rs:36`、`handshakestate.rs:240`）。因此每次封装都使用独立的新临时密钥，不改 Snow，不跨用途复用 XX 临时密钥。

**规范与设计**　使用 Snow 0.10 原生支持的 `Noise_N_25519_ChaChaPoly_SHA256`。在这次单向加密中，B 是发送方，C 是接收方。B 按第 3.1 节确定接收公钥，用它初始化 N，写入一次 32 字节 root。C 用对应静态私钥读取一次。双方随即释放 N 对象，密文直接放进原 XX Msg2。见 [Noise §7.4](https://noiseprotocol.org/noise.html#one-way-handshake-patterns)、[§14](https://noiseprotocol.org/noise.html#security-considerations) 和 Snow `params/patterns.rs:311`、`handshakestate.rs:170`。

**上下文绑定**　双方在 XX 写完或读完 Msg1 后立即保存当时的 `get_handshake_hash()`。B 在构造 Msg2 时已有其余参数，C 从本地状态和通过 XX 校验的 Msg2 取得相同参数。不能用包含密文本身的 Msg2 完成后的哈希来构造这份密文。见 `peer_conn.rs:865`、`peer_conn.rs:1083`、`peer_conn.rs:1117`、`peer_conn.rs:1139`、`peer_conn.rs:1148`、`peer_conn.rs:873`。

双方按相同顺序和无歧义的定长或长度前缀编码，把以下数据作为 N 的 `prologue`。

- 独立的 root 加密用途标识、协议版本和发送方向 B → C。
- XX 完成 Msg1 后的握手哈希、会话所属网络名、C 和 B 的实际 peer ID。
- `a_conn_id`、`b_conn_id`、C 的静态公钥。
- 本次 CREATE 或 SYNC 动作、`b_session_generation` 和 `initial_epoch`。

Snow 将 `prologue` 纳入握手哈希，并用该哈希作为 AEAD 的关联数据。密钥派生和完整性校验分别由 Noise 的 HKDF 和 ChaCha20-Poly1305 完成。上下文不符或标签校验失败时终止握手。见 [Noise §6](https://noiseprotocol.org/noise.html#prologue)、Snow `handshakestate.rs:81`、`symmetricstate.rs:47`、`symmetricstate.rs:108`。

**开销推导**　`encrypted_root_key` 含 32 字节一次性临时公钥、32 字节密文和 16 字节 AEAD 标签，共 80 字节。替代原 32 字节字段后，Msg2 净增约 48 字节，不含 protobuf 编码和能力声明。Msg1 另带 32 字节客户端公钥。见 `src/tunnel/secure_datagram.rs:308`、Snow `handshakestate.rs:242`、`handshakestate.rs:316`、`constants.rs:3`。

### 3.3 能保护什么

**规范与推导**　XX Msg1 的发送方认证等级为 0。B 可以查已有授权，但要等 XX Msg3 验证成功才能确认对端持有对应私钥。若要求在发送任何密文前就确认持钥，方案 A 不满足该要求（[Noise §7.7](https://noiseprotocol.org/noise.html#payload-security-properties)）。

| 场景 | 在密钥安全、授权和绑定检查正确的前提下，方案 A 的预期结果 |
| --- | --- |
| 只知道 C 的公钥 | 即使能读取外层 XX 响应，也无法解密给 C 的 root |
| 首次 CREATE，C 持有自报公钥对应的私钥 | C 能解开新候选。若认证失败，B 销毁候选，任何有效会话都不使用它 |
| 持有另一份有效 credential D | D 的私钥无法解密给 C 的 root |
| 另一台 admin 或 credential peer 的公钥与 C 的原绑定不符 | B 拒绝发送该会话的 root，保留原绑定 |
| 重复收到 Msg1 | B 不发布候选，不改写已建立的共享会话 |
| Msg3 认证的公钥与 Msg1 声明不同 | B 拒绝提交并丢弃候选 |

**前向保密边界**　[Noise §7.7](https://noiseprotocol.org/noise.html#payload-security-properties) 将独立 N 的接收方保密性列为等级 2，IX Msg2 为等级 3。单独保存的 N 密文在 C 静态私钥日后泄露时没有接收方前向保密。正常传输还受外层 XX 临时密钥交换保护。**XX 与 N 的组合需要独立安全评审，不能宣称与 IX 密码学等价，也不能直接套用 IX 的等级。**

**身份边界**　N 单独不认证发送方。C 仍按 XX 和已有可信依据验证 B。首次连接没有可信绑定时，不能仅凭能解密 root 认定对方就是指定 admin。新增公钥在 XX Msg1 中明文可见，同一 credential 的连接可能被关联。见 `peer_conn.rs:761`、`peer_conn.rs:779`、[Noise §3](https://noiseprotocol.org/noise.html#message-format) 和 [§7.7](https://noiseprotocol.org/noise.html#payload-security-properties)。

**公共共享节点**　未持有对应外网 secret 的节点不能验证该网的 HMAC。它必须按外网准入规则和原绑定判断，不能用外网摘要替代 admin 证明（`foreign_network/mod.rs:904`、`foreign_network/mod.rs:1072`）。

#### 为什么 Msg1 不带 secret 证明

**设计决定**　保留原有的加密 `secret_proof`。同网且持有 secret 时，B 在 Msg2 证明自己，C 在 Msg3 证明自己。两端分别对上一条消息结束时的握手哈希计算和验证 HMAC（`peer_conn.rs:1113`、`peer_conn.rs:900`、`peer_conn.rs:753`、`v2.6.4 peer_conn.rs:1082`、`v2.6.4 peer_conn.rs:875`、`v2.6.4 peer_conn.rs:718`）。

**规范与推导**　不采用 `HMAC(secret, e)`。XX 首条消息的 Noise 模式只含 `e`，后面还有应用载荷。Snow 写出公开的临时公钥 `e` 时已将它计入握手哈希，随后还会计入载荷。只认证 `e` 会漏掉网络名、连接 ID、声明的静态公钥等载荷字段，也没有绑定包头中的 peer ID。第 3.2 节额外把双方 peer ID 写进 N 的 `prologue`（[Noise §7.5](https://noiseprotocol.org/noise.html#interactive-handshake-patterns-fundamental)、Snow `params/patterns.rs:351`、`handshakestate.rs:242`、`symmetricstate.rs:101`、`peer_conn.rs:842`、`peer_conn.rs:1083`）。

`e` 随机生成，任何观察者都能读到。无论 HMAC 覆盖 `e` 还是完整的公开上下文，明文标签都会给被动观察者提供相同类型的离线口令验证依据。两者也都不能单独阻止整包重放。

**风险边界**　被动观察者无法从正常 XX 链路直接读到 Msg2、Msg3 的加密证明，握手对端本身却可以读取收到的载荷。**省去首包证明只避免新增被动离线猜测风险。现有设计不具备口令认证密钥交换（PAKE）的弱口令保护能力。** 见 `peer_conn.rs:865`、`peer_conn.rs:942`、`peer_conn.rs:1208`、Snow `params/patterns.rs:354`、`symmetricstate.rs:117`。

**源码**　两个版本的 CLI、TOML 和核心配置路径允许直接提供字符串 `network_secret`，没有统一的最低熵要求。计算 HMAC-SHA256 时直接使用 secret 的字节，没有慢速口令派生。32 字节的输出不会提高原始口令的熵。见 `easytier/src/core.rs:182`、`easytier/src/core.rs:726`、`src/config/toml.rs:655`、`src/config/mod.rs:151`、`context.rs:750`、`v2.6.4 easytier/src/core.rs:157`、`v2.6.4 easytier/src/core.rs:889`、`v2.6.4 easytier/src/common/config.rs:375`、`v2.6.4 easytier/src/common/global_ctx.rs:476`。

**后续方向**　以下措施独立于本次 root 保护，均不作为新版互通的前置条件。

| 方向 | 作用和代价 |
| --- | --- |
| 部署时使用高熵随机 secret | 由安全随机源生成，存量弱口令网络需要协调所有 admin 换密钥。无需改变握手格式 |
| 在代码中加强生成和校验 | 提供高熵随机生成，拒绝已知弱值并给出迁移提示。长度检查不能保证熵，慢速口令派生也只能增加猜测成本 |
| Noise PSK | [Noise §9](https://noiseprotocol.org/noise.html#pre-shared-symmetric-keys) 规定 32 字节 PSK，[§14](https://noiseprotocol.org/noise.html#security-considerations) 要求 256 位熵。`XXpsk0` 在首包混入 PSK，可维持三条消息，但需处理不同握手模式的互通，弱口令风险依然存在。见 Snow `params/patterns.rs:505`、`params/patterns.rs:534`、`builder.rs:109` |
| SPAKE2+ 或 OPAQUE | 通过口令认证密钥交换抵抗基于握手记录的离线猜测。需要设计注册、认证和多 admin 间的记录分发，并处理旧协议兼容，集成成本高。见 [RFC 9383](https://www.rfc-editor.org/rfc/rfc9383.html)、[RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html) |

## 4. 何时改变共享会话

**源码与设计**　现有 `upsert_responder_session` 在 CREATE 时就更新共享表（`peer_session.rs:148`、`v2.6.4 peer_session.rs:116`），`apply_initiator_action` 也会改写已有对象（`peer_session.rs:235`）。两侧都要将准备候选和提交分开。B 必须等 Msg3 的身份验证和准入检查全部成功后才能发布会话。

**CREATE 的安全条件**　未知公钥的持有者能解密发给自己的随机候选。B 在提交前不得将它写入共享表、用于业务或交给其他连接复用。认证失败、超时、取消或提交冲突时，立即销毁候选。以后即使同一公钥重新连接，也必须为新的 CREATE 重新生成 root。这样未通过认证的候选永远不会成为有效会话的密钥（`src/tunnel/secure_datagram.rs:308`）。

**资源限制**　处理首包会消耗计算和内存。生成候选之前先取得有限的并发名额，名额用尽时拒绝新候选。限制候选从创建到提交的总寿命，所有退出路径都要释放名额和临时状态。现有等待 Msg3 的超时只覆盖接收环节，已发布会话的空闲回收也管不到私有候选（`peer_conn.rs:1168`、`peer_session.rs:105`）。

1. **只读选择。** 按准入认可的网络和远端 peer ID 记录本次握手看到的会话、绑定公钥、协议标签和本地修订号，包括查无会话的情况。CREATE 的随机 root 和候选对象仅由本次握手持有。此时不设公钥、不刷新旧对象寿命、不修改 epoch，也不向其他连接开放候选。
2. **发出前检查。** 将同网、Attached、外网和 private mode 的准入判断与连接登记分开。Msg2 前先做已有证据能完成的检查。SYNC 必须有可信原绑定和当前授权，不能等 Msg3 再补。首次升级一律准备新对象和新 root，即使 generation 相同也不能沿用旧协议的密钥。依据见 `peer_manager.rs:382`、`peer_manager.rs:2119`、`peer_manager.rs:2138`、`foreign_network/mod.rs:1024`、`peer_session.rs:326`。
3. **处理重复消息。** Msg1 中的连接 ID 和首包内容只能辅助去重。B 收到 Msg1 后才生成 `b_conn_id`，原有 XX Msg3 回显双方连接 ID。即使去重记录丢失，也不能仅凭首包替换 root、重置收发状态或撤销连接。SYNC 缺少 generation 不代表应重置会话（`peer_conn.rs:841`、`peer_conn.rs:1139`、`peer_conn.rs:1185`、`peer_session.rs:170`、`src/tunnel/secure_datagram.rs:344`）。
4. **条件提交。** 在同一把短时锁下复查授权和预期修订号，原子发布会话、绑定公钥与协议标签。回收重建也必须能识别旧修订。排入发送队列与升级提交按同一顺序检查资格，锁外做网络 I/O。竞争失败、超时或认证失败时丢弃未提交候选，迟到的直连或 relay 结果不得覆盖当前对象。依据见 `peer_session.rs:48`、`peer_session.rs:210`、`relay_peer_map.rs:675`。

**标签语义**　双方各自在完成新版认证并成功提交本地会话时设置标签。直连客户端验证 Msg2、按动作处理密钥并成功发送 Msg3，服务端验证 Msg3。两端分别通过本地准入后才提交。relay IK 接收方核实新版 Msg1 后在回复时条件提交，发起方验证新版 Msg2 后提交。首包的版本声明本身不能设置标签。两条路径都不另等回执，标签只记录本端已确认的结果。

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

**设计判断与估算**　比较的是首次直连时服务端如何保护 credential peer 的 root。三种方案都以客户端在 1 RTT 收到 root 为目标，均未实现或实测。A 按第 6.2 节逐文件估算，B、C 仅有方案级粗估，区间重叠，不能只按行数选型。

| 对比项 | A. XX 单独加密 root | B. 完整 IX 兼容封装 | C. 独立签名 |
| --- | --- | --- | --- |
| 保留原有 XX | 是 | 新端切换到 IX | 是 |
| 修改 credential 授权结构 | 不需要 | 不需要 | 通常需要增加验签公钥 |
| Msg1 即完成持钥认证 | 否 | 否 | 是，需可信验签公钥且签名绑定本次首包 |
| 并行维护两套交互式握手状态 | 不需要 | 需要，同时准备 XX 和 IX 首包 | 不需要 |
| 旧版兼容 | 简单，扩展 protobuf | 较复杂，需封装 IX 首包和区分回复 | 简单，扩展 protobuf |
| 生产代码粗估，不含测试 | 400～700 行 | 500～1000 行 | 500～1000 行 |

**推荐 A**　目标是用小补丁限制 root 的接收者。A 保留现有 XX、credential、OSPF 授权分发和 RTT，改动集中在密钥交付和共享会话提交时机。B 需要在兼容旧端的同时处理两种握手。若必须在发出密文前验证持钥，应评估 C 及其验签公钥分发成本。现有模式和凭据结构见 Snow `params/patterns.rs:351`、`params/patterns.rs:381`、`credential_manager.rs:376`、`easytier-proto/proto/peer_rpc.proto:8`。

### 6.2 生产代码改动与估算

**估算，尚未实现**　以 `0d77b453` 为基线，按新增行和改写后的行计数，替换一行只计一次，不含删除行、生成代码和测试。下表给出一套沿用现有模块的实现拆分。函数和行号指现有源码，新增字段及提交位置属于设计建议。

| 仓库相对路径 | 现有入口与改动理由 | 拟议改动 | 生产行数 |
| --- | --- | --- | ---: |
| `easytier-proto/proto/peer_rpc.proto` | `PeerConnNoiseMsg1Pb`、`PeerConnNoiseMsg2Pb`（`peer_rpc.proto:352`、`peer_rpc.proto:361`）已有 `features`。`RelayNoiseMsg1Pb`、`RelayNoiseMsg2Pb`（`peer_rpc.proto:375`、`peer_rpc.proto:382`）没有该字段 | 直连增加第 5.3 节的两个 bytes 字段，复用 `features`。relay 的 IK 请求和响应各增加一个表示支持新版共享会话语义的 bool，建议字段号分别为 6、11。缺省按旧端识别，避免仅凭 IK 成功就标记升级 | 4～8 |
| `easytier-core/src/peers/conn/peer_conn.rs` | `local_features`、`do_noise_handshake_as_client`、`do_noise_handshake_as_server`（`peer_conn.rs:433`、`peer_conn.rs:817`、`peer_conn.rs:1061`）。`NoiseHandshakeResult` 现在直接带会话，握手返回时就安装到过滤器（`peer_conn.rs:80`、`peer_conn.rs:1284`、`peer_conn.rs:1342`） | 构造和校验新旧字段，保存 Msg1 哈希，共用一套 N 的 `prologue` 编码及一次性加解密。调整客户端验收 Msg2 的顺序，服务端先比较绑定、再用 Msg3 复核。握手结果携带待提交操作，提交后才安装过滤器。收发日志只记必要元数据，避免输出 root、私钥和证明（`peer_conn.rs:693`、`peer_conn.rs:1019`） | 140～220 |
| `easytier-core/src/peers/conn/peer_session.rs` | `PeerSessionEntry`、`get`、`upsert_responder_session`、`apply_initiator_action`（`peer_session.rs:52`、`peer_session.rs:83`、`peer_session.rs:116`、`peer_session.rs:186`）。现有读取会刷新寿命，写入会发布候选或改动旧对象 | 增加只读快照、候选、修订号和协议标签。拆出原公钥比较，按预期条目条件提交。首次升级换对象并使旧引用失效，回收后拒绝迟到结果。复用 `invalidate` 和数据层接口（`peer_session.rs:292`、`peer_session.rs:326`、`peer_session.rs:344`） | 110～190 |
| `easytier-core/src/peers/peer_manager.rs` | `PeerConnectionAdmission` 的 `add_client_tunnel_with_peer_id_hint` 和 `add_tunnel_as_server_with_origin`（`peer_manager.rs:1973`、`peer_manager.rs:2006`、`peer_manager.rs:2058`）。部分同网、Attached 和 private mode 判断在握手返回后（`peer_manager.rs:382`、`peer_manager.rs:2119`、`peer_manager.rs:2138`） | 把 Msg2 前能做的准入检查传给握手，保留认证后复查。限制并发候选数和总寿命，让候选持有名额直至提交或丢弃。错误、超时和任务取消时一并释放临时预留的 ID（`peer_manager.rs:2052`） | 45～85 |
| `easytier-core/src/peers/conn/peer.rs` | `Peer::add_peer_conn` 还会拒绝身份或公钥不一致的连接，随后才开始收包（`peer.rs:193`、`peer.rs:211`、`peer.rs:226`） | 先只读检查角色和公钥，通过后调用条件提交并安装会话，再登记身份和启动收包。提交失败不能留下新绑定或使候选进入业务路径 | 16～32 |
| `easytier-core/src/peers/foreign_network/mod.rs` | `ForeignNetworkManager::add_peer_conn` 在外网条目内检查白名单、身份、连接数和条目是否仍有效（`foreign_network/mod.rs:1015`、`foreign_network/mod.rs:1024`、`foreign_network/mod.rs:1072`、`foreign_network/mod.rs:1119`、`foreign_network/mod.rs:1137`） | 拆出只读的外网授权查询，复用 `is_existing_credential_pubkey_trusted`（`foreign_network/mod.rs:1005`）。在正确的外网条目内完成提交前复查，协调登记与失败清理，避免条目替换后仍发布旧候选 | 25～50 |
| `easytier-core/src/peers/relay_peer_map.rs` | `ensure_session`、`handshake_session` 可直接命中缓存，`handshake_session_once`、`handle_relay_msg1` 共用直连会话表（`relay_peer_map.rs:303`、`relay_peer_map.rs:329`、`relay_peer_map.rs:381`、`relay_peer_map.rs:561`） | 保留 IK 和路由公钥核对。读写新版标记，缓存和握手两条路径都检查原绑定、授权及版本，改用同一条件提交接口。成功后才放行积压数据，隔离迟到响应（`relay_peer_map.rs:490`、`relay_peer_map.rs:648`、`relay_peer_map.rs:686`） | 50～90 |
| `easytier-core/src/peers/context.rs` | `PeerContext::is_pubkey_trusted` 混合了节点公钥和凭据，`is_pubkey_trusted_with_source` 只查路由表（`context.rs:681`、`context.rs:685`、`context.rs:956`、`context.rs:964`） | 增加只查有效 credential 的窄接口，合并同网本地签发记录和 `OspfCredential` 来源，避免误把 `OspfNode` 当作签发记录。沿用原有查询和过期判断 | 10～25 |
| **合计** | **8 个生产文件** | **两处主要改动是直连握手和共享会话提交** | **400～700** |

**复用范围**　`easytier-core/src/peers/route/peer_ospf_route.rs:1001` 已区分两类公钥并过滤过期授权，`easytier-core/src/peers/credential_manager.rs:583` 已能查本地有效凭据。查询补在 `context.rs`，无需修改 OSPF 分发或 credential 格式。同网和外网最终都经过 `PeerMap::add_new_peer_conn` 转交 `Peer::add_peer_conn`（`conn/peer_map.rs:75`、`foreign_network/client.rs:36`、`foreign_network/mod.rs:1134`）。按上述拆分，`conn/peer_map.rs` 和 `foreign_network/client.rs` 沿用现有调用方式，Snow 和业务数据包格式也保持不变。

**工作量判断**　报文字段很少，单次 N 加解密也可直接复用 Snow。更费工的是保证候选在所有准入检查前不可见、限制候选资源、协调直连与 relay 标签，以及验证新旧端双向互通。仅改 protobuf 和 XX 收发无法满足第 4 节。若实际代码还需调整更多登记入口或跨模块同步，估算可能上浮。

**可以单独设计**　完整的 owner、state ID 和 session ID 仲裁，JOIN 双向持钥证明，relay 恢复流程重写，OSPF 路由准入重构，AEAD 与 nonce 生命周期重构，以及完整半开连接状态机。第 4 节中避免重复和迟到提交、限制候选寿命的检查仍然必需。

**剩余风险**　`generation` 仍只用于选择分支。不同 CREATE 都可能从 1 开始，双方各自提交不同 root 时，本地修订号检查无法保证两端一致（`peer_session.rs:136`、`peer_session.rs:205`）。丢失发送计数或接收窗口后，身份认证也不能证明继续使用原 root 的 nonce 安全。无法确认安全复用时，停止复用并重新认证换密钥，不能只重置计数（`src/tunnel/secure_datagram.rs:314`、`src/tunnel/secure_datagram.rs:344`）。

### 6.3 测试量与原方案对照

**估算，尚未实现或运行**　复用现有内存隧道、`NoiseTestPeer`、会话表和 relay 测试，按场景分组。以下只计测试代码，不含搭建跨版本环境、运行测试和协议评审的工时。

| 测试组 | 复用位置与覆盖范围 | 测试行数 |
| --- | --- | ---: |
| 字段和能力 | `tests.rs:427`、`tests.rs:509`、`tests.rs:619`。新旧编码互读，缺失、冲突、长度及 JOIN 字段规则 | 45～80 |
| 一次性 N | `peer_conn.rs:1685` 附近的单元测试。CREATE、SYNC 往返，错误接收密钥、上下文不一致、密文损坏 | 65～115 |
| 候选与原绑定 | `peer_session.rs:478`、`peer_session.rs:552`。只读准备、拒绝补填、未授权候选失效、并发提交、回收后迟到结果 | 100～180 |
| 准入与资源回收 | `peer_manager.rs:4422`、`foreign_network/mod.rs:1710`、`easytier/src/tests/credential_tests.rs:2695`。多 admin、撤销、外网拒绝、超时及取消释放名额 | 70～130 |
| 跨路径防降级 | `relay_peer_map.rs:1003`、`relay_peer_map.rs:1027`。首次升级、旧 IK、缓存、迟到响应、双向切换与积压数据 | 85～155 |
| 旧端互通 | `tests.rs:80`、`tests.rs:329`。复用原握手用例，覆盖第 5.3 节矩阵、无 hint 重连及两端角色互换，另用真实 v2.6.4 验证 | 85～140 |
| **合计** | **测试代码** | **450～800** |

**源码统计与估算**　`git diff --shortstat 6022db72 22e534c6` 显示另一套实现改动 28 个文件，新增 7,195 行、删除 1,397 行，包含测试。方案 A 生产与测试合计约 **850～1,500 行**。范围缩小主要来自复用 XX、IK、数据层和现有授权分发，省去独立会话协议、恢复及路由重构。两者的基线、范围和计数方式不同，不能据此给出精确的节省比例。

### 6.4 实现顺序与验收点

**设计建议**　可以分阶段开发和评审，首次对外声明新版能力时必须具备完整保护。阶段之间不增加配置项。

| 阶段 | 改动 | 进入下一阶段的条件 |
| --- | --- | --- |
| 1. 验证字段和加密 | 定义直连和 relay 字段，完成 N 封装、上下文编码、字段组合检查。先独立测试，不对外声明新版能力 | 旧消息可读，N 输出 80 字节，双方上下文一致，错误密钥和损坏密文不能通过 |
| 2. 验证共享会话提交 | 实现只读快照、候选、授权查询、原绑定比较、标签、条件提交和资源限制 | 准备操作不改表。认证失败、超时、取消和并发冲突都可回收，旧结果不能覆盖新对象 |
| 3. 同时接入直连和 relay | 两端 XX 时序、同网和外网准入、过滤器安装、relay IK 标记与缓存检查一起接入，再声明新版能力 | 两种身份均走三步 XX。首次升级换 root，两个方向切换都保留保护，旧请求拿不到新版 root |
| 4. 发布前验证 | 与 v2.6.4 双向互通，验证重启、无 hint 重连、撤销和并发建连，独立评审 XX 与 N 的组合 | 第 6.5 节的方案 A 场景全部通过，记录第 5.3 节旧端互通的剩余风险 |

**最小可发布单元**　前两阶段可分别验证。上线时，Msg2 加密和原绑定检查、Msg3 后准入与条件提交、直连与 relay 共用的标签及旧结果隔离必须一起生效。否则仍可能提前发布未认证候选，或由另一条路径复用旧状态。

### 6.5 建议验收场景（尚未执行）

| 需要验证的判断 | 通过条件 |
| --- | --- |
| 跨 admin 首次连接 | A 签发 credential，B 同步授权。C 无预置 B 公钥，首次直接连接 B 成功。授权缺失、过期、撤销或网络不符时不提交候选、不交付已有 root |
| 两类身份共用握手 | admin 和 credential peer 的 Msg1 都不带 secret 证明，Msg3 分别通过 HMAC 和有效凭据授权确认身份。仅有证明字段不能授予 admin 权限 |
| 未知身份 CREATE | 即使 C 解开了候选，B 在认证前也不写共享表、不安装业务会话。认证失败后候选销毁，下一次 CREATE 生成独立的新 root |
| 候选资源回收 | 并发达到上限时不再生成候选。超时、取消、拒绝、提交冲突或成功后都归还名额，未提交的候选不会被直连或 relay 查到 |
| 自动保护与消息轮次 | 无需配置。直连 XX 共三条消息，CREATE 和 SYNC 在 Msg2 只带 80 字节加密字段，JOIN 两个密钥字段都不带。relay IK 仍为两条消息 |
| 接收公钥与原绑定一致 | 另一台持有相同 secret 的 admin 或另一份合法 credential 换公钥时均不能取得 C 的 root。缺失历史绑定也不能补填后 SYNC。Msg3 与 Msg1 公钥不同时丢弃候选 |
| 密文只在本次上下文中有效 | 用错误私钥解密、更改任一绑定字段或损坏 AEAD 标签均失败，不安装 root，不回退旧协议 |
| 新旧双向互通 | 分别与 v2.6.4 互为客户端、服务端，核对第 5.3 节每种字段组合和标签状态 |
| 共享会话不会被旧结果覆盖 | 中止握手、重复首包、并发直连与 relay 或迟到响应均不发布过期候选，不重置已有会话 |
| 升级不影响独立 ID | 两台设备共用 credential，只升级其中一台。该 ID 换 root 并拒绝旧协议，另一台仍用旧协议互通 |
| 旧 relay 不误打标签 | v2.6.4 先建立 relay，再以同一 ID 走无 hint 的旧 XX 直连。旧 IK 不产生新版标签，旧会话可继续 SYNC |
| 回滚和重连能区分 | 同实例无 hint 重连且服务端保留会话时观察到旧 SYNC。重启取得新 ID 后首次为 CREATE，旧条目可独立回收 |
| 两条路径保护一致 | 直连升级后切换 relay，反向再测一次。旧缓存不能返回升级后的 root，缺少证明或握手超时均不能触发降级 |

**独立的口令治理验收**　若另行实施第 3.3 节的生成和校验改进，验证新 secret 使用安全随机源生成，已知弱值被拒绝，存量网络收到明确迁移提示。该项不计入方案 A 的改动量或发布条件。
