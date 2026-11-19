# RemoteFIDO 隧道协议规格（PROTOCOL v1）

- 版本：v1（草案，待审阅）
- 对应需求：`docs/DESIGN.md` 第 5 章（私有协议需求）
- 依托实现：QUIC（RFC 9000）+ TLS 1.3（RFC 8446）
- 规范性用语：MUST / MUST NOT / SHOULD / MAY 按 RFC 2119 解释

---

## 0. 与 DESIGN.md 的映射

| 需求 | 本规格对应 |
|---|---|
| PR-H-001 临时 X25519 + HKDF-SHA512 | §3.2：TLS 1.3 强制 `X25519` 组；应用层 HKDF-SHA512 派生会话绑定 |
| PR-H-002 长期身份密钥签 transcript | §2.2：TLS 证书即长期身份，`CertificateVerify` 覆盖完整握手 transcript；`spki_sha256` 为固定标识 |
| PR-H-003 随机 nonce + 版本防降级 | §3.1 双方 32 字节 nonce；§14 版本协商 |
| PR-H-004 方向独立密钥 + AEAD | §3.2：TLS 1.3 每方向独立流量密钥；AEAD 由 TLS 提供 |
| PR-H-005 失败即关闭、不泄露长期密钥 | §2.5、§9 |
| PR-F-001 DATA payload 为原始 CTAP CBOR | §5.2、§12 |
| PR-F-002 每方向单调 seq | §6 |
| PR-F-003 RP/凭据哈希参与绑定 | §7（交叉校验；密码学完整性由 TLS 提供） |
| PR-F-004 帧上限可配置 | §5.3 |
| PR-F-005 控制帧 | §8 |
| 5.4 状态机 | §10 |

---

## 1. 术语

| 术语 | 含义 |
|---|---|
| A / Client | 发起连接方（Linux 虚拟认证器侧） |
| B / Server | 接受连接方（Android / Linux 调试版） |
| `spki_sha256` | 对端 X.509 证书 `SubjectPublicKeyInfo` 的 SHA-256，小写十六进制 64 字符 |
| 会话 | 一条 QUIC 连接上完成会话绑定后的状态，由 `session_id` 标识 |
| 帧 | 隧道层的最小传输单元（§5） |
| 权限粒度 | `per_request` / `per_session` / `remember` |

---

## 2. 传输层

### 2.1 QUIC 参数

| 项 | 值 | 说明 |
|---|---|---|
| ALPN | `husec-tunnel/1` | 不匹配则 TLS 握手失败，**不降级** |
| 端口 | UDP 8443（默认，可配置） | |
| 流模型 | 每会话 **1 条双向流**（stream 0 由 A 发起） | 控制帧与数据帧共用该流，靠 `type` 区分 |
| 顺序 | 依赖 QUIC 流内有序 | 因此序号只做重放/跳号检测，不做重排序 |
| 空闲超时 | QUIC `max_idle_timeout = 30s` | 应用层另有 300s 会话空闲超时 |
| 保活 | `keep_alive_interval = 10s` | 连接级 |
| 最大流数据 | 与 `max_frame_payload` 对齐（默认 32768 + 帧头） | 超限由应用层先拒 |
| 拥塞控制 | 默认（CUBIC） | 数据量小，无需调优 |
| 0-RTT | **禁用** | 防重放（PR-F-002 精神） |

### 2.2 身份与证书

- 两端各持一张 **P-256 自签证书**（ECDSA-SHA256），首次启动由 `rcgen` 生成，私钥存平台安全位置：Linux `0600` 文件 + 目录 `0700`；Android 存 Keystore（不可导出）。
- 证书 **就是**长期身份密钥（满足 PR-H-002）。不额外引入第二套身份密钥，避免"双身份"带来的信任语义混乱。
- TLS 1.3 **双向认证（mTLS）**：B 用自签 CA 校验 A 时不做链校验，而是**指纹固定**；反之亦然。
- 扩展字段：证书 `subject CN` 任意，**不得**包含用户身份信息；设备标识仅存在于本地数据库。
- 证书有效期 3650 天；轮换即视为新身份，需重新配对。

### 2.3 指纹固定校验器

实现两个 rustls 校验器（`transport::pinning`）：

```text
PinnedServerVerifier::verify_server_cert(cert)
  fp = sha256(cert.spki)
  if session.mode == Pairing:
      if pairing_window_open: record fp_pending, accept, flag "unverified"
      else: reject(HANDSHAKE_FAILED)
  else:
      if fp ∈ pairings[peer_id].spki_sha256: accept
      else: reject(PEER_ID_MISMATCH)
```

- 必须校验 `ServerName`：客户端以对端 `peer_id`（不是域名）作为 SNI，服务端接受任意 SNI 但记录。
- 必须校验签名算法在允许集合内：仅 `ecdsa_secp256r1_sha256`。
- 必须校验有效期与 `not_before`（允许 ±5 分钟时钟偏差）。
- **必须**在接受连接后、发送任何业务数据前完成证书验证（rustls 默认行为）。

### 2.4 TLS 参数

| 项 | 要求 |
|---|---|
| 版本 | 仅 TLS 1.3（`min = max = TLSv1_3`） |
| 密钥交换组 | 仅 `X25519`（PR-H-001） |
| 密套件 | `TLS13_AES_256_GCM_SHA384` 或 `TLS13_CHACHA20_POLY1305_SHA256`（PR-H-004） |
| 签名算法 | `ecdsa_secp256r1_sha256` |
| 会话恢复 | **禁用** ticket（防跨会话密钥复用，AC-009） |
| 密钥更新 | 每 2^20 帧或 1 小时触发 QUIC key update |

### 2.5 失败处理

任何 TLS/证书/ALPN 失败：关闭连接、记审计 `handshake_failed` 与对端地址，**不返回**详细原因（防探测），不写入任何长期密钥材料（PR-H-005）。

---

## 3. 会话建立（会话绑定）

### 3.1 消息序列

```text
A                                          B
|-- QUIC + TLS1.3 (mTLS, ALPN) ----------->|
|<-----------------------------------------|
|-- SESSION_INIT {ver,a_nonce,caps,peer_id}->|
|<-- SESSION_ACCEPT {ver,b_nonce,session_id,selected_ver,caps,approval_mode}-|
|  [双方本地计算 exporter -> HKDF-SHA512 -> session_id]      |
|  [A 校验 session_id 与本地计算值一致]                       |
|-- SESSION_OPEN {session_id, auth_tag} --->|
|<-- SESSION_READY {} ----------------------|
|  === ESTABLISHED，seq 从 0 开始 ===        |
```

- `a_nonce` / `b_nonce`：各 32 字节 CSPRNG，**每连接唯一**。
- 若 `SESSION_ACCEPT.session_id` 与 A 计算值不一致 → `HANDSHAKE_FAILED`，关闭。
- 若 `SESSION_OPEN.auth_tag` 校验失败 → `HANDSHAKE_FAILED`，关闭。
- 未配对时 B 必须先返回 `SESSION_ACCEPT` 再在 `SESSION_READY` 前拒绝（配对流程见 §4）。

### 3.2 会话密钥派生

```text
exporter = TLS-Exporter(label = "EXPORTER-husec-tunnel-v1",
                        context = a_nonce || b_nonce,
                        length = 32)

PRK = HKDF-SHA512-Extract(salt = "husec/1 session binding",
                          IKM  = exporter)

OKM = HKDF-SHA512-Expand(PRK,
                         info   = "husec/1 session id" ,
                         length = 32)

session_id = OKM[0..16]
auth_tag   = HKDF-SHA512-Expand(PRK, "husec/1 open auth", 32)
```

- `TLS-Exporter` 使用 RFC 5705 / RFC 8446 §7.5 语义（`export_keying_material`）。
- 因 TLS 1.3 的 exporter 与**本条连接**的握手 transcript 绑定，故 `session_id` 天然绑定到该 TLS 通道：任何第三方或另一条连接都无法复现（PR-H-003）。
- `auth_tag` 用于 `SESSION_OPEN` 的显式确认，防止"半开"状态被误用。
- **不派生**应用层 AEAD 密钥：载荷加密由 TLS 提供（见 DESIGN.md 偏差 D-1）。

### 3.3 常量

| 名称 | 值 |
|---|---|
| `PROTO_VER` | `1` |
| `SESSION_ID_LEN` | 16 |
| `NONCE_LEN` | 32 |
| `AUTH_TAG_LEN` | 32 |
| `HKDF_HASH` | SHA-512 |

### 3.4 会话失效条件

以下任一发生即 `CLOSE`，销毁会话状态（含序号、缓存 `getInfo`、审批缓存）：

1. 空闲超时（§10）
2. 绝对生命周期到期（12h）
3. `REPLAY_DETECTED` / `SEQ_GAP` / `CONTEXT_MISMATCH` / `VERSION_MISMATCH`
4. 配对被撤销
5. QUIC 连接关闭或 key update 失败
6. 审批 `remember` 记录被删除

失效后**不得**复用任何旧密钥（AC-009），必须重新 TLS + 会话绑定。

---

## 4. 配对（PAIR）

### 4.1 前置条件

- B 侧用户主动开启配对窗口（默认 120s，单次 1 个 A）。
- B 显示 6 位码 `C`（000000–999999，`CSPRNG`，每 30s 刷新，刷新即作废旧码）。
- A 侧用户在 CLI 输入同一 `C`。
- 双方此时均处于 `Pairing` 模式（证书未固定）。

### 4.2 流程

```text
A                                          B
|-- TLS (unverified, 记录 fp_a) ----------->|  (记录 fp_b)
|-- PAIR_BEGIN {ver, a_nonce, spki_a} ----->|
|<-- PAIR_CHALLENGE {ver, b_nonce, spki_b, code_id}-|
|  [双方各自计算 pair_key / proof]           |
|-- PAIR_PROVE {proof_a} ------------------->|  B 校验 proof_a
|<-- PAIR_PROVE {proof_b} -------------------|  A 校验 proof_b
|<-- PAIR_RESULT {ok, fp_a, fp_b} ----------|  B 本地等待用户点击"确认配对"
|-- PAIR_CONFIRM {} ------------------------>|  B 写入 pairings，返回 ok
|<-- PAIR_RESULT {ok} ----------------------|
```

- B 在 `PAIR_PROVE` 通过后**必须**要求本地用户点击确认（显示 `fp_a` 前 8 位 + A 的声明标签），否则 `PAIRING_FAILED`。
- A 在收到 `PAIR_RESULT{ok}` 后写入 `pairings`。
- 双方对 `spki` 的声明必须与实际证书一致，否则 `PEER_ID_MISMATCH`。

### 4.3 证明计算

```text
pair_exporter = TLS-Exporter("EXPORTER-husec-pair-v1",
                             context = a_nonce || b_nonce, length = 32)

pair_key = HKDF-SHA256-Extract(salt = UTF8(C),            # 6 位码
                               IKM  = pair_exporter)

proof_X  = HMAC-SHA256(pair_key,
             "A"|"B" || spki_sha256(A) || spki_sha256(B) ||
             a_nonce || b_nonce || code_id)
```

- 校验用**常量时间比较**。
- 6 位码的作用是"证明 B 侧有人在场并参与了本次配对"，**不是**唯一的认证因子；抗 MITM 由 `pair_exporter` 绑定 TLS 通道实现：中间人终止两条 TLS 会话会得到两个不同的 exporter，证明必然不匹配。
- 失败 3 次即关闭配对窗口并记审计 `pairing_failed`；同一源地址 5 分钟内最多 5 次尝试（简单限速，防在线爆破）。
- 码不得出现在日志中（仅记 `code_id`）。

### 4.4 存储与撤销

- `pairings(peer_id, spki_sha256, label, created_at, last_seen, approval_default)`。
- 撤销：删除记录 → 立即 `CLOSE` 该 peer 的全部会话 → 后续连接在 TLS 阶段即 `PEER_ID_MISMATCH`（或按策略返回 `PAIRING_REQUIRED`，两者均满足 AC-010）。

---

## 5. 帧封装

### 5.1 流内成帧

QUIC 流是字节流，故每帧前置 **4 字节大端无符号长度** `frame_len`，表示其后（帧头 + 载荷）的总字节数。

```text
+----------------+---------------------------+
| frame_len: u32 | frame (frame_len bytes)   |
+----------------+---------------------------+
```

- `frame_len` 必须满足 `MIN_FRAME_LEN ≤ frame_len ≤ MAX_FRAME_LEN`。
- 读取方必须先读 4 字节，再读足 `frame_len`；不足即视为流结束。

### 5.2 帧结构与字段

```text
TunnelFrame {
  version        : u8      // 必须 = 1
  type           : u8      // 0x01 DATA | 0x02 CONTROL | 0x03 ERROR
  flags          : u16 BE  // v1 必须 = 0
  session_id     : [16]
  seq            : u64 BE  // 每方向从 0 开始，单调 +1
  aad_flags      : u8      // bit0 = rp_id_hash 存在，bit1 = credential_id_hash 存在
  payload_len    : u32 BE
  rp_id_hash     : [32]?   // 仅当 aad_flags.bit0 = 1；SHA-256(UTF-8 rp_id)
  cred_id_hash   : [32]?   // 仅当 aad_flags.bit1 = 1；SHA-256(credential_id 原始字节)
  payload        : [payload_len]
}
```

- 固定部分长度：1+1+2+16+8+1+4 = **33 字节**；可变上下文 0/32/64 字节。
- `payload_len` 必须等于实际剩余字节数，否则 `FRAME_INVALID`。
- `version ≠ 1` → `VERSION_MISMATCH`（§14）。
- `flags ≠ 0` → `FRAME_INVALID`（v1 严格拒绝，避免未来语义被旧实现对未知位误解）。
- `aad_flags` 其余位必须为 0。
- `type = DATA` 时 `payload` 为**未经修改的原始 CTAP CBOR 请求/响应**（PR-F-001）。
- `type = CONTROL` 时 `payload` 为 CBOR 编码的控制消息（§8）。
- `type = ERROR` 时 `payload` 为 CBOR `{code: u16, detail: tstr?}`；`detail` 不得含敏感信息。
- 帧内字段无填充、无对齐要求。

### 5.3 上限

| 常量 | 默认 | 可配置 |
|---|---|---|
| `MAX_FRAME_PAYLOAD` | 32768 | 是（1024–262144） |
| `MAX_FRAME_LEN` | 33 + 64 + `MAX_FRAME_PAYLOAD` | 随上式 |
| `MAX_CTAPHID_MESSAGE` | 7609（A 侧） | 否（协议固定） |

超过上限：读到 `frame_len` 即判 `FRAME_TOO_LARGE`，**不读取载荷**，立即关闭会话（PR-F-004）。

---

## 6. 序号与重放防护

- 每个方向独立维护 `next_seq`（发送）与 `last_seq`（接收），初值 0。
- 发送方：每帧写入当前 `seq`，随后 `+1`。**不得**跳号或复用。
- 接收方：

```text
if seq == last_seq + 1: accept; last_seq = seq
else if seq <= last_seq:  REPLAY_DETECTED  -> CLOSE + 审计
else:                     SEQ_GAP          -> CLOSE + 审计
```

- 接收方 `last_seq` 初值 `-1`（即首帧必须为 0）。
- 因 QUIC 流保证有序，`SEQ_GAP` 只会出现在实现错误或主动注入场景；一律视为攻击。
- 会话重建后序号**重置为 0**，但 `session_id` 不同，故旧帧无法被误接受。

---

## 7. 上下文绑定与 B 侧交叉校验

### 7.1 A 侧职责

A 在发送 DATA 帧前，对 CTAP 请求做**只读**提取（不得修改 payload 字节）：

| 命令 | 提取字段 | 生成的上下文 |
|---|---|---|
| `0x01 makeCredential` | `rp.id` | `rp_id_hash` |
| `0x02 getAssertion` | `rp.id`、`allowList[].id`（若存在且唯一） | `rp_id_hash`、`cred_id_hash` |
| 其他 | 无 | `aad_flags = 0` |

提取失败（CBOR 非法）时：A **不得**本地伪造错误，应原样转发并置 `aad_flags=0`（让 B 返回权威的 `CTAP2_ERR_INVALID_CBOR`）。

### 7.2 B 侧强制校验顺序

```text
on DATA frame:
  1. 会话存在且 ESTABLISHED            else SESSION_EXPIRED
  2. tail_seq 校验                      -> §6
  3. 帧长/flags/version 校验            -> FRAME_INVALID / VERSION_MISMATCH
  4. session_id == 本会话 id            else SESSION_EXPIRED
  5. 配对仍有效（pubkey 未被撤销）        else PAIRING_REQUIRED -> CLOSE
  6. CTAP 命令白名单（最小集）            else 回 CTAP1_ERR_INVALID_COMMAND
  7. 解析 CTAP 参数，重算 rp_id_hash / cred_id_hash
     - 与帧内 aad_flags 声明不一致       else CONTEXT_MISMATCH -> CLOSE
     - 凭据不属于该 rp_id                else CTAP2_ERR_NO_CREDENTIALS + 审计
  8. 授权粒度检查（§11）
  9. 本地 UP/UV（§7.3）
 10. 执行签名，返回响应
```

第 7 步是 SR-002 的落地：**B 从不信任 A 的上下文声明**，只信自己从 CTAP 参数算出的值。

### 7.3 B 侧独立 UV/UP（SR-003、FR-R-005、AC-004）

- A 可以在控制帧中发送 `UV_HINT`（提示"用户已在本机确认"），B **必须**将其视为**纯提示**，不得据此跳过本地验证。
- B 对 `makeCredential` 与 `getAssertion` 必须至少完成 **UP**（本地点击/按键）。
- 若 RP 要求 `uv=true`，或本地策略 `require_uv=true`，B 必须完成 **UV**（生物识别/PIN）。
- 若本地 UV 未完成，B 返回 `USER_DENIED`（映射 `CTAP2_ERR_OPERATION_DENIED`），**任何情况下不得签名**。
- 该判断在 B 的可信执行路径上完成，A 无法影响（SEC-005）。

---

## 8. 控制帧与消息定义

控制帧 `type = 0x02`，payload 为 **CBOR 规范化编码**（确定性编码：短长度优先、无重复键、map 键有序）。所有结构均带 `"t"` 字段标识类型，未知 `t` 必须返回 `FRAME_INVALID`（v1 不做前向兼容）。

### 8.1 消息表

| `t` | 方向 | 字段 | 语义 |
|---|---|---|---|
| `SESSION_INIT` | A→B | `ver:u8, a_nonce:bstr32, caps:u32, peer_id:tstr?` | 会话开始 |
| `SESSION_ACCEPT` | B→A | `ver:u8, sel_ver:u8, b_nonce:bstr32, session_id:bstr16, caps:u32, approval_mode:u8` | 接受并给出绑定值 |
| `SESSION_OPEN` | A→B | `session_id:bstr16, auth_tag:bstr32` | 显式确认 |
| `SESSION_READY` | B→A | `{}` | 进入 ESTABLISHED |
| `PING` | 双向 | `nonce:u64` | 保活/时延探测 |
| `PONG` | 双向 | `nonce:u64` | 回应 |
| `CANCEL` | 双向 | `reason:u8` | 取消进行中操作 |
| `CLOSE` | 双向 | `code:u16, reason:tstr?` | 正常关闭 |
| `AUTH_REQUIRED` | B→A | `method:u8, timeout_s:u16` | 告知 A 侧需展示"等待 B 确认" |
| `USER_APPROVAL` | A→B | `uv_hint:bool, up_hint:bool, note:tstr?` | **仅提示**，B 不得据此放行 |
| `APPROVAL_REQUEST` | B→A | `rp_id:tstr, op:u8, granularity:u8, expires_at:u64` | 供 A 展示状态 |
| `APPROVAL_RESULT` | B→A | `result:u8, granularity:u8` | `0=denied,1=allowed` |
| `UV_HINT` | A→B | `done:bool` | 同 `USER_APPROVAL`，仅提示 |
| `PAIR_BEGIN` / `PAIR_CHALLENGE` / `PAIR_PROVE` / `PAIR_RESULT` / `PAIR_CONFIRM` | 双向 | 见 §4 | 配对 |

`caps:u32` 位定义（TXT 中也复用）：

| 位 | 含义 |
|---|---|
| 0 | 支持常驻凭据（rk） |
| 1 | 支持内建 UV |
| 2 | 支持 clientPIN |
| 3 | 支持硬件后端 |
| 4 | 支持软件后端 |
| 5 | 支持 `remember` 授权粒度 |
| 6 | 支持 `per_session` 授权粒度 |

`approval_mode:u8`：`0=per_request, 1=per_session, 2=remember`。

### 8.2 大小限制

控制帧 payload ≤ 4096 字节（配对消息除外，≤ 8192）。超限 `FRAME_TOO_LARGE`。

---

## 9. 错误码

### 9.1 隧道错误码（`u16`）

| 值 | 名称 | 场景 | A 侧对外表现 |
|---|---|---|---|
| 0x0001 | `REMOTE_UNREACHABLE` | QUIC 连接失败/超时 | `CTAP1_ERR_OTHER` + UI 提示 |
| 0x0002 | `HANDSHAKE_FAILED` | TLS/绑定/证明失败 | 拒绝，提示配对失败 |
| 0x0003 | `PEER_ID_MISMATCH` | 证书指纹不符 | 安全告警，不建立会话 |
| 0x0004 | `SESSION_EXPIRED` | 超时/会话不存在 | 需重新握手 |
| 0x0005 | `REPLAY_DETECTED` | 序号重复/过旧 | 关闭会话 + 审计 |
| 0x0006 | `USER_DENIED` | B 侧拒绝 | `CTAP2_ERR_OPERATION_DENIED` |
| 0x0007 | `UV_REQUIRED` | B 要求本地 UV | 触发 B 侧验证，A 展示"请在设备 B 上验证" |
| 0x0008 | `FRAME_TOO_LARGE` | 超上限 | 拒绝并关闭 |
| 0x0009 | `POLICY_BLOCKED` | 策略禁止 | 明确的策略错误 |
| 0x000A | `BACKEND_UNAVAILABLE` | 后端不可用 | `CTAP1_ERR_OTHER` |
| 0x000B | `VERSION_MISMATCH` | 版本不符 | 拒绝连接，提示升级 |
| 0x000C | `FRAME_INVALID` | 结构非法 | 关闭会话 |
| 0x000D | `SEQ_GAP` | 跳号 | 关闭会话 + 审计 |
| 0x000E | `PAIRING_FAILED` | 配对失败 | 提示重试 |
| 0x000F | `PAIRING_REQUIRED` | 未配对/已撤销 | 引导配对 |
| 0x0010 | `CONTEXT_MISMATCH` | 上下文与 CTAP 内容不符 | 拒绝签名 + 关闭 |
| 0x0011 | `SESSION_LIMIT` | 超出并发会话数 | 拒绝新会话 |
| 0x0012 | `CANCELLED` | 已取消 | `CTAP2_ERR_KEEPALIVE_CANCEL` |
| 0x0013 | `INTERNAL` | 未分类内部错误 | `CTAP1_ERR_OTHER` |

### 9.2 到 CTAP 状态码的映射（A 侧）

```text
REMOTE_UNREACHABLE | BACKEND_UNAVAILABLE | INTERNAL  -> 0x7F CTAP1_ERR_OTHER
USER_DENIED / 本地 UP 超时                            -> 0x27 CTAP2_ERR_OPERATION_DENIED
UV_REQUIRED 且 A 无法完成                             -> 0x34 CTAP2_ERR_UV_BLOCKED
POLICY_BLOCKED                                        -> 0x28 CTAP2_ERR_NOT_ALLOWED
CANCELLED                                             -> 0x25 CTAP2_ERR_KEEPALIVE_CANCEL
其他隧道错误                                          -> 0x7F CTAP1_ERR_OTHER
```

映射表集中在一处（`ctap::status::map_tunnel_error`），并有单元测试覆盖。

---

## 10. 状态机与定时器

### 10.1 状态转移

| 当前 | 事件 | 下一状态 | 动作 |
|---|---|---|---|
| `IDLE` | 手动配置/发现候选 | `DISCOVERED` | 记录候选 |
| `DISCOVERED` | `connect()` | `HANDSHAKING` | 发 QUIC ClientHello |
| `HANDSHAKING` | TLS+绑定成功 | `ESTABLISHED` | 发送 `SESSION_OPEN` 并等待 `READY` |
| `HANDSHAKING` | 任一步失败 | `FAILED` | `CLOSE`，清理临时密钥 |
| `FAILED` | — | `CLOSED` | 审计 |
| `ESTABLISHED` | DATA 帧 | `ESTABLISHED` | 处理 CTAP |
| `ESTABLISHED` | 需 B 侧审批 | `WAIT_USER_APPROVAL` | 发 `AUTH_REQUIRED`，A 侧 keepalive |
| `WAIT_USER_APPROVAL` | `APPROVAL_RESULT` | `ESTABLISHED` | 继续或拒绝 |
| `WAIT_USER_APPROVAL` | 超时 | `ESTABLISHED` | 回 `USER_DENIED` |
| `ESTABLISHED` | `CLOSE`/错误 | `CLOSING` | 发 `CLOSE`，停止发送 |
| `CLOSING` | 对端确认或 2s 超时 | `CLOSED` | 销毁会话密钥与缓存 |
| `ESTABLISHED` | 安全违规 | `ERROR` | 记审计 → `CLOSED` |
| `CLOSED` | 任意帧 | `CLOSED` | 丢弃且不回应（防放大） |

### 10.2 定时器

| 名称 | 值 | 作用 |
|---|---|---|
| `TLS_HANDSHAKE` | 5s | 未完成即 `HANDSHAKE_FAILED` |
| `SESSION_BIND` | 5s | `INIT`→`OPEN`→`READY` |
| `PAIR_WINDOW` | 120s（B） | 配对窗口 |
| `PAIR_CODE_TTL` | 30s（刷新）/ 300s（绝对） | 6 位码有效期 |
| `APPROVAL` | 60s | B 侧用户确认 |
| `CTAP_OP` | 30s | 单次 CTAP 操作上限 |
| `CANCEL_ACK` | 500ms | 取消生效期限 |
| `SESSION_IDLE` | 300s | 无 DATA 即过期 |
| `SESSION_MAX` | 12h | 强制重新握手 |
| `PING_INTERVAL` | 15s（空闲时） | 保活 |
| `PING_TIMEOUT` | 10s | 无 PONG 即判死 |
| `CTAPHID_KEEPALIVE` | 80ms | 审批期间对浏览器保活 |

所有定时器到期都必须产生**明确的错误码**，禁止无限等待（DESIGN.md 第 12 章第 7 条）。

---

## 11. 授权粒度（FR-R-008）

| 粒度 | 生效范围 | 存储 | 失效条件 |
|---|---|---|---|
| `per_request` | 单次 CTAP 操作 | 内存 | 操作结束 |
| `per_session` | 当前 `session_id` 内同一 `rp_id` | 内存 | 会话关闭 |
| `remember` | 同一 `peer_id` + `rp_id`，TTL 默认 24h | B 本地库 | TTL 到期 / 用户撤销 / 配对撤销 |

- `remember` 仅可对 `getAssertion` 生效；`makeCredential` 每次必须 local UP（防静默建凭据）。
- 粒度提升必须由 B 侧用户显式选择，A 不得请求或暗示。
- 任何粒度下，`require_uv=true` 的 RP 每次都必须完成 UV。

---

## 12. 数据面不变量

1. A **MUST NOT** 修改 DATA 帧 `payload` 中的任何字节（INV-2、PR-F-001）。
2. A **MAY** 只读提取：命令字节、`rp.id`、`allowList[].id`（§7.1）。**MUST NOT** 解析或改写其他业务字段。
3. B 对 `payload` 做完整 CTAP2 校验；解析失败返回权威 CTAP 状态码，不返回隧道错误。
4. 一帧对应一个完整 CTAP 请求/响应；与 CTAPHID 分片无关（分片在 A 本地完成）。
5. `getInfo` 在远程会话建立后由 A 缓存；缓存失效即视为后端不可用（返回 `BACKEND_UNAVAILABLE` 或重连）。
6. 响应帧的 `aad_flags` **MUST** 与对应请求一致（B 回显），便于 A 侧审计关联。

---

## 13. 保活与取消

### 13.1 审批期间

- B 收到需要审批的请求后，**不阻塞** QUIC 读取循环，而是并发等待用户输入。
- B 向 A 发 `AUTH_REQUIRED`；A 立即开始向浏览器发送 `CTAPHID_KEEPALIVE(0x02 UPNEEDED)`，间隔 80ms。
- B 审批超时（60s）→ `APPROVAL_RESULT{denied}` + `USER_DENIED` → A 回 `CTAP2_ERR_OPERATION_DENIED` 并停止 keepalive。

### 13.2 取消

- 浏览器发 `CTAPHID_CANCEL` → A 停止 keepalive，向 B 发 `CANCEL{reason=user}`。
- B 必须在 500ms 内中止审批/签名，返回 `CANCELLED`。
- B 侧用户主动取消 → `APPROVAL_RESULT{denied}`，A 映射为 `CTAP2_ERR_KEEPALIVE_CANCEL`（与浏览器取消语义一致）。
- 取消后同一会话可继续下一个操作。

---

## 14. 版本协商与降级拒绝

- `SESSION_INIT.ver` 与 `PAIR_BEGIN.ver` 必须为 `1`。
- B 收到非 1 → 回 `ERROR{VERSION_MISMATCH}` 并 `CLOSE`，**不得**协商降级（PR-H-003、SEC-004）。
- 帧头 `version` 与消息 `ver` 必须一致，否则 `VERSION_MISMATCH`。
- ALPN 不匹配、TLS 版本低于 1.3、密钥交换组非 X25519：直接 TLS 失败，不重试降级。
- 未来升级：ALPN 提升为 `husec-tunnel/2`，v1 端点收到未知 ALPN 直接拒绝。

---

## 15. 测试向量与拒绝用例

### 15.1 派生向量（实现时需能复现）

固定输入（用于单元测试，**非**生产值）：

```text
a_nonce  = 000102...1f (32B)
b_nonce  = 202122...3f (32B)
exporter = 404142...5f (32B, 模拟 TLS exporter)

期望 session_id = <实现后填入，纳入 tests/vectors/session.json>
期望 auth_tag   = <同上>
```

> 说明：由于 exporter 依赖真实 TLS，向量测试在 `crypto` 层直接注入 exporter 值，验证 HKDF 与切片逻辑。

### 15.2 帧样例

```text
DATA, rp_id_hash 存在, payload = 3 字节 A1 01 02, seq = 0, session_id = 11*16:
frame_len = 0x00000021 + 32 + 3 = 0x00000044 (68)
33 字节头: 01 01 0000 | 1111...11 | 0000000000000000 | 03 | 00000003 | (rp_id_hash 32B)
```

（具体字节串在实现时由 `tests/vectors/frame.json` 固化，含正例与畸形例。）

### 15.3 拒绝用例

| ID | 输入 | 期望 |
|---|---|---|
| P-01 | `frame_len` 超出 `MAX_FRAME_LEN` | `FRAME_TOO_LARGE` + CLOSE，且不读载荷 |
| P-02 | `version = 2` | `VERSION_MISMATCH` + CLOSE |
| P-03 | `flags = 0x0001` | `FRAME_INVALID` + CLOSE |
| P-04 | `aad_flags = 0x80` | `FRAME_INVALID` |
| P-05 | `payload_len` 与实际不符 | `FRAME_INVALID` |
| P-06 | `seq` 重复 | `REPLAY_DETECTED` + CLOSE |
| P-07 | `seq` 跳号 | `SEQ_GAP` + CLOSE |
| P-08 | `session_id` 错误 | `SESSION_EXPIRED` |
| P-09 | `rp_id_hash` 与 CTAP `rp.id` 不符 | `CONTEXT_MISMATCH`，不签名 |
| P-10 | 非白名单命令（如 `0x0A credentialManagement`） | 回 `CTAP1_ERR_INVALID_COMMAND`，会话保持 |
| P-11 | 配对证明错误 | `PAIRING_FAILED`，3 次后关窗 |
| P-12 | 未固定指纹的连接 | TLS 阶段拒绝 |
| P-13 | `remember` 审批但 `require_uv` | 仍强制 UV |
| P-14 | A 发送 `uv_hint=true` 而 B 未 UV | `USER_DENIED`，不签名 |
| P-15 | 非规范 CBOR（重复键/非最短编码） | `CTAP2_ERR_INVALID_CBOR` |

---

## 16. 保留与扩展

- `flags` 与 `aad_flags` 的未定义位在 v1 **必须为 0**。
- 控制消息未知 `t` **必须**拒绝（v1 不做静默忽略）。
- 预留 `type = 0x04`（`STREAM`，用于未来大对象分块）；v1 收到即 `FRAME_INVALID`。
- 任何破坏兼容的变更提升 ALPN 与 `PROTO_VER`，不提供降级路径。

---

## 17. 待确认项

1. 默认端口 8443/UDP 是否沿用（与 DESIGN.md 示例一致）。
2. 帧上限默认 32768 是否合适（大 attestation 对象通常 < 4KB；32768 足够且留余量）。
3. `SESSION_MAX = 12h`、`SESSION_IDLE = 300s`、审批 60s 是否合适。
4. `remember` TTL 默认 24h 是否合适。
5. 是否需要保留"口令式 PIN 在 A 侧输入"的兼容模式（当前设计：clientPIN 全隧道到 B）。
