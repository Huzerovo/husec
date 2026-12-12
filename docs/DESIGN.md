跨网络 FIDO2 认证软件需求设计文档

文档用途：供大模型/实现者理解并生成架构、模块、接口与测试用例。
规范关键词：MUST / MUST NOT / SHOULD / SHOULD NOT / MAY 按 RFC 2119 解释。
版本：v0.1
状态：需求草案

---

1. 项目概述

1.1 项目名称

跨网络 FIDO2 认证软件（Working Name：RemoteFIDO）

1.2 一句话描述

在设备 A 上提供标准 CTAP2 虚拟认证器，将 FIDO2/WebAuthn 的 CTAP 命令透明隧道到设备 B 的远程认证器后端；同时支持设备 A 本地的物理安全密钥与软件密钥，三条路径对上层表现一致。

1.3 核心目标

1. 设备 A 对浏览器/操作系统暴露一个标准 CTAP2 虚拟认证器，上层无需感知本地或远程差异。
2. 支持三类认证后端：
   · 物理密钥：USB/NFC/BLE 安全密钥、指纹安全密钥、TPM 等。
   · 软件密钥：由操作系统密钥库/TPM/安全飞地保管私钥。
   · 远程密钥：通过私有加密协议使用设备 B 上的认证器完成签名。
3. 设备 A 能通过内网服务发现或手动配置找到设备 B。
4. 设备 A 与设备 B 完成双向认证握手后，建立加密隧道。
5. 隧道层对 CTAP 帧透明传输，不解析 makeCredential / getAssertion 业务语义。
6. 设备 B 的用户在场验证必须由 B 独立完成，A 的“已批准”标志不可作为 B 签名的唯一依据。

1.4 非目标

1. MUST NOT 声称通过 FIDO 联盟认证，除非另行完成认证。
2. MUST NOT 实现完整 caBLE/Hybrid Transport 标准；私有协议可借鉴其隧道思想。
3. MUST NOT 在普通文件或日志中存储明文私钥。
4. MUST NOT 保证跨公网 NAT 穿透；首版面向内网/可路由网络/手动配置。
5. MUST NOT 让设备 A 代替设备 B 执行“用户在场”断言。
6. MUST NOT 将 mDNS 广播内容作为身份认证依据。

---

2. 术语与实体

术语 定义
设备 A 代理侧设备，运行 RemoteFIDO 客户端，暴露虚拟 CTAP2 认证器。
设备 B 远程认证器侧设备，运行 RemoteFIDO 服务端，执行真实 CTAP 认证。
虚拟认证器 VA 设备 A 上对 OS/浏览器暴露的 CTAP2 接口。
认证器后端 AB 真正执行 authenticatorMakeCredential / authenticatorGetAssertion 的实体。
CTAP 帧 标准 CTAP2 CBOR 请求/响应消息。
隧道帧 私有协议中封装 CTAP 帧的控制/数据消息。
RP WebAuthn Relying Party，依赖方网站/应用。
用户在场 UV User Verification，如指纹、PIN、生物识别。
用户存在 UP User Presence，如按键确认。
策略引擎 决定某次请求走本地物理、本地软件或远程路径的模块。

---

3. 系统架构约束

3.1 逻辑组件

```mermaid
flowchart LR
  Browser[浏览器/OS/WebAuthn Client] --> VA[设备A: 虚拟CTAP2认证器]
  VA --> Policy[策略引擎/凭据管理器]
  Policy --> LocalHW[本地物理认证器驱动]
  Policy --> LocalSW[本地软件密钥后端]
  Policy --> TunnelC[隧道客户端]
  TunnelC <-->|私有加密隧道| TunnelS[设备B: 隧道服务端]
  TunnelS --> RemoteAB[设备B: CTAP认证器后端]
  Disc[服务发现/手动配置] --> TunnelC
```

3.2 强制架构不变量

1. INV-1：设备 A 的虚拟认证器 MUST 对上层暴露标准 CTAP2 接口。
2. INV-2：隧道数据面 MUST 传输原始 CTAP CBOR 帧，隧道层 MUST NOT 修改 CTAP 业务字段。
3. INV-3：设备 B MUST 在执行签名前执行本地策略检查与必要的 UV/UP。
4. INV-4：远程会话 MUST 绑定 session_id、rp_id、credential_id 与序号，防重放。
5. INV-5：软件密钥私钥 MUST 存入 OS 密钥库/TPM/安全飞地，或使用受保护密钥封装。
6. INV-6：所有远程传输 MUST 在 AEAD 加密信道中进行。
7. INV-7：日志 MUST NOT 包含私钥、PIN、生物特征模板、完整 CTAP 断言签名原文。

---

4. 功能需求

4.1 虚拟 CTAP2 认证器（设备 A）

ID 需求 优先级
FR-A-001 系统 MUST 向 OS/浏览器暴露一个 CTAP2 虚拟认证器，支持 authenticatorMakeCredential、authenticatorGetAssertion、authenticatorGetInfo、authenticatorClientPIN、authenticatorReset 中首版要求的最小集合。 P0
FR-A-002 虚拟认证器 MUST 支持 internal、usb、hybrid 或自定义传输标识的可配置呈现。 P0
FR-A-003 虚拟认证器 MUST 将请求交给策略引擎选择后端，并将后端响应按原 CTAP 语义返回。 P0
FR-A-004 虚拟认证器 SHOULD 支持 CTAP2.1 的常驻密钥/可发现凭据能力，具体能力由后端能力聚合决定。 P1
FR-A-005 当远程后端不可达时，虚拟认证器 MUST 返回明确的 CTAP 错误，而不是挂起。 P0

4.2 策略引擎与凭据管理

ID 需求 优先级
FR-P-001 策略引擎 MUST 根据 RP ID、用户配置、凭据元数据选择本地物理、本地软件或远程后端。 P0
FR-P-002 策略引擎 MUST 维护凭据索引：credential_id -> backend_type, backend_id, rp_id, created_at, discoverable。 P0
FR-P-003 策略引擎 MUST 支持“仅允许硬件密钥”“优先远程”“远程不可用回退本地软件”等策略。 P1
FR-P-004 策略引擎 MUST NOT 在未获用户授权时自动将凭据创建到远程设备。 P0
FR-P-005 策略引擎 SHOULD 支持按 RP 禁用远程路径。 P1

4.3 本地物理认证器路径

ID 需求 优先级
FR-HW-001 系统 MUST 通过标准驱动/库（如 libfido2 或等价实现）将 CTAP 帧转发到物理认证器。 P0
FR-HW-002 物理路径行为 MUST 与常见安全密钥软件一致：UP/UV 由物理设备完成。 P0
FR-HW-003 系统 MUST 支持至少一种物理传输（USB HID 优先）。NFC/BLE 为 P1。 P0/P1
FR-HW-004 物理设备移除时 MUST 返回可识别错误并清理会话。 P0

4.4 本地软件密钥路径

ID 需求 优先级
FR-SW-001 软件密钥私钥 MUST 存放在 OS 密钥库、TPM、安全飞地或受保护密钥封装中。 P0
FR-SW-002 签名操作 MUST 在受保护环境内完成，应用进程不得直接导出明文私钥。 P0
FR-SW-003 软件后端 MUST 支持用户验证：系统生物识别/PIN/系统解锁，或应用级 PIN。 P0
FR-SW-004 软件后端对上层表现 MUST 与物理认证器一致，包括 CTAP 错误码语义。 P0
FR-SW-005 软件密钥的备份/迁移 MUST 由用户显式触发，并采用加密导出或平台迁移机制。 P1

4.5 远程密钥路径

ID 需求 优先级
FR-R-001 设备 A MUST 能通过手动输入地址/二维码/内网发现获得设备 B 候选。 P0
FR-R-002 设备 A 与设备 B MUST 执行双向认证握手，生成会话密钥。 P0
FR-R-003 握手完成后，设备 A MUST 仅通过加密隧道传输 CTAP 帧。 P0
FR-R-004 设备 B MUST 对每个远程请求检查会话上下文、序号、RP ID、凭据 ID 与策略。 P0
FR-R-005 设备 B MUST 独立执行 UP/UV；A 传来的批准标志只能作为提示。 P0
FR-R-006 设备 B SHOULD 在自身界面显示请求来源、RP ID、设备 A 标识，并请求用户确认。 P0
FR-R-007 远程会话 MUST 支持超时、取消、断线重连与重放拒绝。 P0
FR-R-008 远程路径 MUST 支持“仅本次允许”“本次会话允许”“记住该设备”三种授权粒度。 P1

4.6 服务发现

ID 需求 优先级
FR-D-001 设备 B SHOULD 通过 mDNS/DNS-SD 广播服务类型，如 _remotefido._tcp.local。 P1
FR-D-002 发现记录 TXT MUST 仅包含协议版本、服务实例 ID、能力位；MUST NOT 包含用户身份、设备名等敏感信息。 P0
FR-D-003 设备 A MUST 将发现结果视为“候选”，MUST 通过握手认证后才可信任。 P0
FR-D-004 系统 SHOULD 支持手动配置设备 B 地址与指纹/公钥，作为无 mDNS 环境的替代。 P0

---

5. 私有协议需求

5.1 协议分层

层 职责
发现层 mDNS/DNS-SD 或手动配置，产出候选端点。
握手层 双向认证、密钥交换、会话建立。
会话层 序号、窗口、超时、取消、错误映射。
数据层 封装原始 CTAP CBOR 帧。

5.2 握手需求

ID 需求
PR-H-001 双方 MUST 使用临时 X25519 密钥交换，并通过 HKDF-SHA512 派生方向独立的会话密钥。
PR-H-002 双方 MUST 使用长期身份密钥对握手 transcript 签名；设备 B 的身份公钥可由设备 A 首次配对时固定。
PR-H-003 握手 MUST 包含随机 nonce 与协议版本，防重放与降级。
PR-H-004 握手完成后 MUST 派生 c2s_key、s2c_key、c2s_iv、s2c_iv，使用 AEAD（如 AES-256-GCM 或 ChaCha20-Poly1305）。
PR-H-005 握手失败 MUST 关闭连接并记录安全事件，不泄露长期密钥信息。

5.3 隧道帧格式需求

数据帧逻辑结构：

```text
TunnelFrame {
  version: uint8,
  type: uint8,          // DATA / CONTROL / ERROR
  flags: uint16,
  session_id: bytes[16],
  seq: uint64,
  aad_context: {
    rp_id_hash: bytes[32]?,
    credential_id_hash: bytes[32]?
  },
  payload_len: uint32,
  payload: bytes,       // DATA 时为原始 CTAP CBOR 帧
  tag: bytes[16]        // AEAD 认证标签
}
```

ID 需求
PR-F-001 type=DATA 的 payload MUST 为未经修改的 CTAP CBOR 帧。
PR-F-002 每个方向 MUST 维护单调递增 seq，接收方 MUST 拒绝重复或过旧序号。
PR-F-003 aad_context 中已知的 RP/凭据哈希 MUST 参与 AEAD AAD，防跨 RP 重放。
PR-F-004 单帧最大长度 MUST 可配置；超限 MUST 返回 FRAME_TOO_LARGE。
PR-F-005 控制帧 MUST 支持 PING、CANCEL、CLOSE、AUTH_REQUIRED、USER_APPROVAL。

5.4 会话状态机

```text
IDLE -> DISCOVERED -> HANDSHAKING -> ESTABLISHED
ESTABLISHED -> WAIT_USER_APPROVAL -> ESTABLISHED
ESTABLISHED -> CLOSING -> CLOSED
HANDSHAKING -> FAILED -> CLOSED
ESTABLISHED -> ERROR -> CLOSED
```

状态 允许动作
IDLE 手动配置/发现
DISCOVERED 发起握手
HANDSHAKING 交换握手消息
ESTABLISHED 传输 CTAP 数据帧
WAIT_USER_APPROVAL 等待 B 侧用户确认
CLOSING 发送 CLOSE，清理密钥
CLOSED 拒绝任何帧

---

6. 接口需求（供实现者生成模块）

6.1 虚拟认证器接口

```text
VirtualAuthenticator.handle_ctap(request: bytes, transport_ctx: TransportContext) -> bytes
```

要求：

1. 输入为原始 CTAP CBOR 请求。
2. 输出为原始 CTAP CBOR 响应或标准 CTAP 错误。
3. 不得向上层暴露远程/本地差异。

6.2 策略引擎接口

```text
PolicyEngine.select_backend(request_meta: RequestMeta) -> BackendRef
PolicyEngine.record_credential(credential_meta: CredentialMeta) -> void
PolicyEngine.revoke_credential(credential_id: bytes) -> void
```

RequestMeta 至少包含：rp_id、client_data_hash、credential_id?、operation、user_presence_hint、uv_required。

6.3 后端统一接口

```text
AuthenticatorBackend.get_info() -> CTAPGetInfoResponse
AuthenticatorBackend.make_credential(ctap_request: bytes) -> bytes
AuthenticatorBackend.get_assertion(ctap_request: bytes) -> bytes
AuthenticatorBackend.cancel() -> void
```

物理、软件、远程后端 MUST 实现同一语义接口。

6.4 隧道客户端/服务端接口

```text
TunnelClient.connect(endpoint, expected_peer_id) -> Session
TunnelClient.send_ctap(session, ctap_frame) -> ctap_response
TunnelClient.close(session) -> void

TunnelServer.accept() -> Session
TunnelServer.on_ctap(session, ctap_frame) -> ctap_response
TunnelServer.require_user_approval(session, context) -> ApprovalResult
```

---

7. 安全需求

ID 需求
SR-001 所有远程通信 MUST 使用 AEAD 加密与双向认证。
SR-002 设备 B MUST 对每个远程 getAssertion 检查 rp_id 与 credential_id 是否属于当前授权上下文。
SR-003 设备 B MUST NOT 仅凭设备 A 的“UV 已完成”消息执行签名。
SR-004 设备 B SHOULD 显示 RP ID 与请求来源，并要求本地确认。
SR-005 系统 MUST 防重放：序号单调、nonce 唯一、会话短期有效。
SR-006 私钥、PIN、生物模板 MUST NOT 写入日志、崩溃转储或遥测。
SR-007 软件密钥私钥 MUST 由 OS 密钥库/TPM/安全飞地保护；文件后端为受支持的生产选项，MUST 使用平台绑定密钥加密，并在 TPM 不可用时默认回退且要求用户确认。
SR-008 配对信息 MUST 支持撤销；撤销后旧会话 MUST 失效。
SR-009 系统 SHOULD 提供远程访问审计日志：时间、A 标识、B 标识、RP ID、操作、结果，不含签名原文。
SR-010 mDNS 发现结果 MUST 经握手认证后才可信任。

---

8. 错误码与错误映射

错误码 场景 上层表现
REMOTE_UNREACHABLE B 不可达 CTAP ERR_OTHER 或明确 UI 错误
HANDSHAKE_FAILED 握手失败 拒绝连接，提示配对失败
PEER_ID_MISMATCH B 身份不匹配 安全告警
SESSION_EXPIRED 会话超时 要求重新握手
REPLAY_DETECTED 序号重复/过旧 关闭会话并审计
USER_DENIED B 侧用户拒绝 CTAP ERR_OPERATION_DENIED
UV_REQUIRED B 要求本地 UV 触发 B 侧验证
FRAME_TOO_LARGE 帧超限 拒绝并关闭
POLICY_BLOCKED 策略禁止 返回策略错误
BACKEND_UNAVAILABLE 本地/远程后端不可用 返回 CTAP 错误

---

9. 配置需求

示例配置：

```yaml
# 本地守护进程
version: 1
virtual_authenticator:
  enabled: true
  transports: ["internal", "usb", "hybrid"]
active_backend: "remote"
policy:
  default_backend: "remote"
  fallback_order: ["remote", "software", "hardware"]
  allow_remote_create: false
  rp_rules:
    "example.com":
      allow_remote: true
      require_uv: true
discovery:
  mdns_enabled: true
  service_type: "_remotefido._tcp.local"
manual_peers:
  - id: "remote-study"
    endpoint: "quic://192.168.1.20:8443"
    pinned_spki_sha256: "base64..."
software:
  key_store: "file"
storage:
  state_dir: "/var/lib/husec"
  audit_dir: "/var/log/husec"
```

```yaml
# 远程认证端
version: 1
listen: "0.0.0.0:8443"
identity: "/var/lib/husec-remote/identity.pem"
approval:
  mode: "per_request"   # per_request | per_session | remember
  show_rp_id: true
backends:
  hardware:
    enabled: true
  software:
    enabled: true
    key_store: "os_keychain"
storage:
  state_dir: "/var/lib/husec-remote"
  audit_dir: "/var/log/husec-remote"
```

---

10. 验收标准

10.1 功能验收

ID Given / When / Then
AC-001 Given 设备 A 已启用虚拟认证器，When 浏览器调用 WebAuthn 注册，Then 系统按策略选择后端并返回合法 CTAP 响应。
AC-002 Given 选择远程后端且 B 可达，When 执行 makeCredential，Then B 生成/存储凭据，A 返回的响应与标准认证器语义一致。
AC-003 Given 远程会话已建立，When A 发送 getAssertion，Then B 校验 RP/凭据上下文并独立请求本地用户确认。
AC-004 Given 设备 A 发送伪造“UV 已批准”标志，When B 未完成本地 UV，Then B 必须拒绝签名。
AC-005 Given 重放旧 seq 的隧道帧，When B 接收，Then B 返回 REPLAY_DETECTED 并关闭会话。
AC-006 Given 本地物理密钥被移除，When 正在认证，Then A 返回可识别错误且不挂起。
AC-007 Given 软件密钥已创建，When 检查存储，Then 私钥不在普通文件或日志中。
AC-008 Given mDNS 返回恶意伪造 B，When A 未完成握手认证，Then A 不得将其视为可信远程设备。
AC-009 Given 远程会话超时，When 再次请求，Then 必须重新握手，不得复用旧密钥。
AC-010 Given 用户撤销配对，When 旧会话尝试发送帧，Then B 必须拒绝。

10.2 安全验收

ID 检查项
SEC-001 抓包检查：隧道内无明文 CTAP 业务字段。
SEC-002 日志检查：无私钥、PIN、生物模板、完整断言签名。
SEC-003 重放测试：重复/乱序/跨 RP 帧均被拒绝。
SEC-004 降级测试：协议版本降级被拒绝。
SEC-005 设备 A 失陷模拟：B 仍要求本地 UV/UP 与策略确认。

---

11. 测试与里程碑建议

阶段 交付物 验收
M1 设备 A 虚拟 CTAP2 + 本地物理/软件后端 AC-001、AC-006、AC-007
M2 私有握手 + 隧道数据面 + 设备 B 远程后端 AC-002、AC-003、SEC-001
M3 安全加固：重放、上下文绑定、B 侧独立 UV AC-004、AC-005、SEC-003、SEC-005
M4 发现、配对管理、策略与审计 AC-008、AC-009、AC-010
M5 兼容性与自动化测试 全量验收

---

12. 大模型实现提示（约束摘要）

实现者在生成代码或方案时必须遵守：

1. 设备 A 只做“虚拟 CTAP 呈现 + 策略路由 + 隧道封装”，不得解析 CTAP 业务参数。
2. 设备 B 是安全边界：必须独立执行 UP/UV、RP 绑定、凭据校验。
3. 远程数据面只传输原始 CTAP CBOR 帧；控制面单独定义。
4. 所有远程通信必须先握手再传数据，且 AEAD 加密。
5. 软件密钥必须使用平台安全存储；不得明文落盘。
6. mDNS 只用于发现候选，不用于认证。
7. 所有错误必须映射到明确错误码，不得无限等待。
8. 验收以 Given/When/Then 用例和抓包/日志检查为准。
