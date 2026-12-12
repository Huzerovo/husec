# RemoteFIDO 实现计划（PLAN）

- 版本：v0.1（草案，待审阅）
- 对应需求：`docs/DESIGN.md` v0.1
- 配套规格：`docs/PROTOCOL.md` v1
- 状态：已实现（验收结果见 `docs/ACCEPTANCE.md`）

---

## 1. 已确认决策

| 编号 | 决策项 | 结论 |
|---|---|---|
| D-01 | 角色映射 | Linux = 本地（虚拟 CTAP2 认证器）；Android = 远程认证端（远程认证器）；另提供 Linux 版 B 用于联调与自动化测试 |
| D-02 | 交付范围 | M1–M5 全量（本地后端、隧道、安全加固、发现/配对/策略/审计、自动化验收） |
| D-03 | 代码组织 | Rust 共享核心（`husec-core`）+ Linux 守护进程/CLI + Android Kotlin/Compose |
| D-04 | 传输层 | QUIC（quinn + rustls），应用层做会话绑定 |
| D-05 | 虚拟认证器呈现 | 单一活动认证器（single active authenticator） |
| D-06 | A 端形态 | 常驻守护进程 + CLI，图形界面后置 |
| D-07 | 配对方式 | 6 位配对码 + 双向证书公钥固定 |
| D-08 | 服务发现 | mDNS/DNS-SD 必做，手动配置同样支持 |
| D-09 | 打包 | `.deb` + systemd unit + udev 规则；签名 release APK |
| D-10 | 测试环境 | 有实体安全密钥 + TPM 2.0，物理/软件后端按真实硬件实现 |
| D-11 | 语言 | 中文文档、中文 UI/CLI 文案，标识符与 API 英文 |
| D-12 | CTAP 命令集 | 最小集：`authenticatorGetInfo`、`authenticatorMakeCredential`、`authenticatorGetAssertion`、`authenticatorClientPIN`、`authenticatorReset` |

---

## 2. 与 DESIGN.md 的偏差（请重点审阅）

> 以下偏差均为满足"更少攻击面 / 可交付"而做，逐条给出依据。若你要求严格逐字实现原文档，请指出，我改回。

### D-1 QUIC 承担握手密码学，应用层只做会话绑定

DESIGN.md PR-H-001 ~ PR-H-004 要求自研 X25519 + HKDF-SHA512 + AEAD 握手。本方案由 **TLS 1.3**（QUIC 内建）承担：X25519 密钥交换（显式限定 `kx_groups = [X25519]`）、HKDF 派生流量密钥、AEAD（AES-256-GCM 或 ChaCha20-Poly1305）、长期身份密钥对 transcript 签名（`CertificateVerify`）。

应用层补一条 **会话绑定**：TLS exporter + 双方 nonce 经 HKDF-SHA512 派生 `session_id`，任何一端都能验证"这帧属于这条 TLS 通道"，从而满足 INV-4、PR-H-003、PR-H-005 的意图，并让 PR-H-004 的"方向独立密钥"由 TLS 提供（无需二次加密）。

**收益**：不重复加密、不重复实现密码学、无自研 AEAD 误用风险。
**代价**：`c2s_key/s2c_key/c2s_iv/s2c_iv` 不再是显式的应用层字段。

### D-2 帧结构省略 `tag`，`aad_context` 改为"交叉校验上下文"

DESIGN.md 5.3 的 `TunnelFrame` 含 16 字节 `tag`。QUIC 已对整条流做 AEAD 与完整性保护，逐帧再加 tag 属重复且会引入 nonce 管理复杂度。

`aad_context` 保留为语义绑定字段：A 用 `SHA-256(rp_id)`、`SHA-256(credential_id)` 填充，B **必须重算并比对** CTAP 明文内容，不一致即 `CONTEXT_MISMATCH` 并关闭会话（SR-002、PR-F-003 的实质防护）。

**残余风险（已知并接受）**：A 若完全失陷，可在自己会话内伪造上下文；这与"B 是安全边界"的设计一致——B 的交叉校验保证 A 不能把 RP-X 的帧冒充成 RP-Y，远程端的本地 UV/UP 与策略仍是最终闸门（SEC-005）。

### D-3 传输从 `wss://` 改为 `quic://`

DESIGN.md 第 9 节示例配置使用 `wss://`。本方案为 `scheme = "quic"`，端口同为 8443/UDP。配置解析器拒绝 `ws`/`wss` scheme 并给出迁移提示。

### D-4 `clientPIN` 由活动后端处理，A 不维护 PIN 状态

最小集里 `authenticatorClientPIN` 的帧原样隧道到活动后端（远程）或交给本地后端；A 不解析 PIN 子命令、不持有 sharedSecret。这满足"单一活动认证器"与"A 不解析业务语义"。多后端同时启用 PIN 的场景不在 v1 范围。

### D-5 跨后端常驻凭据不枚举

单一活动认证器语义下：`getInfo`、`makeCredential`、`reset`、`clientPIN` 只作用于**活动后端**。`getAssertion` 若携带 `allowList`，A 用凭据索引判定归属；归属不是活动后端时返回 `CTAP2_ERR_NO_CREDENTIALS` 并记审计（不静默切换，避免 AAGUID/PIN 状态错乱）。切换活动后端是显式操作（`husecctl backend switch`）。

### D-6 Linux 虚拟认证器使用 `uhid` + CTAPHID（安全封装）

这是唯一不需要改造浏览器/不依赖插件、真正"对 OS 暴露标准 CTAP2"的路径。不采用 Chrome DevTools Virtual Authenticator 或浏览器扩展（均不满足 INV-1）。

实现使用 `uhid-virt` 安全封装事件布局，只保留报告描述符与事件语义；权限按
`docs/ADD_NOTE.md` 使用系统已有的 `input` 组与 udev 规则，不新增用户/组。

### D-7 Android 不承担本地 角色

Android 无公开 API 可对外暴露 FIDO 认证器（需 root/系统签名）。Android 端只做 B。

### D-8 mDNS 使用纯 Rust 实现，不引入 avahi 守护进程依赖

采用 `mdns-sd` crate（组播 socket 自持）。好处：无需 dbus/avahi 依赖，容器与最小系统可运行；代价需自测多网卡与 IPv6 场景。若你要求必须走 avahi，我改。

---

### D-9 文件后端是受支持的生产选项

`software.key_store: file` 是默认值，不再需要额外开关，用于无 TPM / 无物理密钥的设备。
显式配置 `key_store: tpm` 时，`allow_insecure_fallback: true` 允许 TPM 不可用时自动回退，
并要求 `husecctl confirm-backend` 确认。安全边界：机器绑定加密，不防御本机 root。
file 后端的 UV 由本地审批完成（`uv_by_approval`），不要求用户设置或输入 client PIN；
TPM 后端仍使用软件 PIN。

### D-10 网络侧拆分为普通用户进程

root 守护进程不再持有 QUIC 连接或解析网络数据；`husec-web-bridge` 以普通用户运行，
经 `/run/husec/web-bridge.sock`（`0660 root:input`）交互。信任数据由守护进程下发，
网络桥不落盘、不做策略决定。不新增用户/组。

## 3. 总体架构

```mermaid
flowchart TB
  subgraph A["本地：Linux"]
    B1["浏览器 / libfido2"] -->|"/dev/hidrawN (CTAPHID)"| U["uhid 虚拟 HID"]
    U --> VA["husec-core: VirtualAuthenticator"]
    VA --> POL["PolicyEngine"]
    POL --> HWB["本地物理后端<br/>libfido2"]
    POL --> SWB["本地软件后端<br/>TPM2 ESAPI"]
    POL --> RB["远程后端<br/>TunnelClient"]
    RB --> ST["Store: SQLite<br/>凭据索引/配对/审计"]
    POL --> ST
    CTL["husecctl"] <-->|"Unix socket"| BROKER["husecd broker"]
    BROKER --> POL
  end
  RB ==>|"QUIC + TLS1.3<br/>AEAD / seq / 会话绑定"| TS["远程认证端：隧道服务端"]
  subgraph B["远程认证端：Android（或 Linux 调试版）"]
    TS --> POLB["远程端策略 + 审批"]
    POLB --> AB["软件认证器后端<br/>Keystore + 生物识别"]
    POLB --> HWB2["（P1）外接 USB 密钥"]
    POLB --> STB["Store: SQLite<br/>凭据/配对/审批/审计"]
  end
  MDNS["mDNS _remotefido._tcp"] -.->|"仅候选"| RB
```

**关键数据流（远程 makeCredential）**

1. 浏览器经 CTAPHID 发送 `authenticatorMakeCredential` → `uhid` → `husecd`。
2. `VirtualAuthenticator` 解析**最小元数据**（命令字节、`rp.id`、`allowList[].id`），原样保留 payload 字节。
3. `PolicyEngine` 判定活动后端；远程则将原始帧封装为 DATA 帧。
4. QUIC 流内发送，B 校验会话/序号/上下文/配对/审批粒度。
5. B 本机弹出审批（显示 RP ID + A 标识）→ 生物识别 → Keystore 内签名。
6. CTAP 响应原样回传；A 不修改任何业务字段，仅按 CTAP 语义回给浏览器。

---

## 4. 仓库结构

```text
husec/
├── Cargo.toml                     # workspace
├── docs/
│   ├── DESIGN.md                  # 既有需求
│   ├── PLAN.md                    # 本文档
│   ├── PROTOCOL.md                # 协议规格
│   └── acceptance/                # AC/SEC 验收报告（实现阶段产出）
├── crates/
│   ├── husec-core/                # 跨平台核心，无平台 UI 依赖
│   │   └── src/
│   │       ├── proto/             # 帧编解码、控制帧、会话绑定、错误码
│   │       ├── crypto/            # HKDF-SHA512、exporter、常量时间比较
│   │       ├── ctap/              # CBOR、最小元数据提取、状态码
│   │       ├── transport/         # quinn endpoint、证书固定校验器
│   │       ├── policy/            # 规则求值、后端选择
│   │       ├── backend/           # AuthenticatorBackend trait + 分发
│   │       ├── store/             # SQLite schema、审计 writer
│   │       └── ffi.rs             # UniFFI 导出（供 Android）
│   ├── husecd/                    # Linux 本地 守护进程
│   │   └── src/
│   │       ├── main.rs            # 启动、配置加载、信号处理
│   │       ├── uhid.rs            # /dev/uhid 虚拟 HID 设备
│   │       ├── ctaphid.rs         # CTAPHID 分片/通道/keepalive
│   │       ├── va.rs              # VirtualAuthenticator 实现
│   │       ├── backends/hw.rs     # libfido2 物理后端
│   │       ├── backends/sw.rs     # TPM2 软件后端
│   │       ├── backends/remote.rs # 经 web-bridge socket 的远程后端
│   │       ├── backends/mock.rs   # 测试用模拟认证器
│   │       ├── broker.rs          # 会话/审批/取消协调
│   │       ├── ipc.rs             # Unix socket 控制面
│   │       └── discovery.rs       # mDNS 浏览
│   ├── husecctl/                  # CLI（配对、后端、策略、审计、诊断）
│   ├── husec-web-bridge/          # 普通用户运行：QUIC/TLS、配对、CTAP 转发
│   └── husec-remote/                   # Linux 调试版 B（服务端 + 审批 TTY）
├── android/
│   ├── app/src/main/java/dev/husec/authenticator/
│   │   ├── tunnel/                # Rust 核心绑定、FGS、连接管理
│   │   ├── authn/                 # Keystore、BiometricPrompt、认证器后端
│   │   ├── ui/                    # Compose：审批、配对、设备、审计、设置
│   │   └── data/                  # Room：凭据/配对/审计
│   └── rust/                      # cargo-ndk 构建产物接入
├── packaging/
│   ├── deb/                       # 控制文件、postinst、systemd、udev、tmpfiles
│   └── android/                   # release 签名配置说明
└── tests/
    ├── e2e/                       # 本地↔远程 回环、libfido2 端到端脚本
    ├── security/                  # SEC-001 抓包、SEC-002 日志扫描
    └── vectors/                   # 协议测试向量
```

---

## 5. 模块设计

### 5.1 `husec-core`

| 模块 | 职责 | 关键类型 |
|---|---|---|
| `proto::frame` | 长度前缀 + 帧头编解码、上限校验 | `TunnelFrame`, `FrameHeader`, `FrameType` |
| `proto::control` | 控制帧 CBOR 编解码 | `ControlMessage` 枚举 |
| `proto::session` | 会话绑定、`session_id` 派生、序号状态机 | `SessionKeys`, `SeqWindow`, `SessionState` |
| `proto::error` | 隧道错误码、CTAP 状态码映射 | `TunnelError` |
| `crypto` | HKDF-SHA512、TLS exporter、固定校验 | `derive_session_id()`, `constant_time_eq()` |
| `ctap::cbor` | 严格 CBOR 解析（拒绝非规范编码） | `Value`, `Decoder` |
| `ctap::meta` | 只读提取 `rp.id` / `allowList[].id` / 命令码 | `RequestMeta` |
| `ctap::status` | CTAP2 状态码常量与响应构造 | `CtapStatus` |
| `transport` | quinn 端点、ALPN、证书固定校验器 | `PinnedClientVerifier`, `PinnedServerVerifier` |
| `policy` | 规则求值（RP 规则、fallback、禁用远程） | `PolicyEngine`, `BackendRef` |
| `backend` | 统一后端接口（DESIGN.md 6.3） | `trait AuthenticatorBackend` |
| `store` | SQLite schema、迁移、审计 JSONL | `CredentialIndex`, `PairingStore`, `AuditLog` |

**后端接口**（三端语义一致）：

```rust
pub trait AuthenticatorBackend: Send + Sync {
    fn get_info(&self) -> Result<Vec<u8>, BackendError>;      // 原始 CTAP getInfo 响应
    fn make_credential(&self, raw: &[u8]) -> Result<Vec<u8>, BackendError>;
    fn get_assertion(&self, raw: &[u8]) -> Result<Vec<u8>, BackendError>;
    fn cancel(&self) -> Result<(), BackendError>;
    fn capabilities(&self) -> BackendCaps;                    // rk / uv / pin / transports
}
```

`raw` 为**未经修改的原始 CTAP CBOR 字节**（INV-2、PR-F-001）。

### 5.2 `husecd`（Linux 本地）

- **uhid.rs**：使用 `uhid-virt` 注册 FIDO 用法页（`0xF1D0`）的 64 字节 IN/OUT 设备；
  只维护报告描述符/VID/PID 和事件语义，事件字节布局交给安全封装。
- **bridge.rs**：监听 `/run/husec/web-bridge.sock`（`0660 root:input`），与普通用户运行的
  `husec-web-bridge` 做 JSON RPC。
- **backends/remote.rs**：把远程 CTAP 转成 socket RPC，不持有 QUIC 连接。
- **ctaphid.rs**：4 字节通道 ID、`INIT`/`PING`/`MSG`/`CANCEL`/`KEEPALIVE`/`ERROR`/`WINK`/`LOCK`；64 字节包，初始化包载荷 57B、续包 59B，最大消息 7609B；超时与 `ERR_MSG_TIMEOUT`。
- **va.rs**：`handle_ctap(request, transport_ctx) -> response`，调用策略引擎 → 后端。远程不可达时立即返回 `CTAP1_ERR_OTHER` 并把 UI 错误码写入审计（FR-A-005）。
- **broker.rs**：会话表（每通道一个）、进行中的操作、取消传播、审批状态、keepalive 定时器。
- **backends/hw.rs**：libfido2 枚举（按 VID/PID 与序列排除自建 uhid 设备，防回环）、打开/关闭、热拔插检测（`libudev` 监视 + I/O 错误映射）。
- **backends/sw.rs**：TPM2 ESAPI 主密钥封装 + 每凭据 ECDSA P-256 密钥；私钥永不出 TPM；UV 见 §8.2。
- **ipc.rs**：`/run/husec/control.sock`（0660，属主 `husec`），CLI 调用；不暴露到网络。
- **discovery.rs**：浏览 `_remotefido._tcp.local`，仅收集候选，不建立信任。

### 5.3 `husecctl`

子命令（中文帮助文案）：
`status` / `backends list|switch` / `pair start|confirm|cancel` / `peers list|revoke` / `policy show|set` / `audit tail|export` / `discover browse` / `selftest`。

### 5.4 `husec-remote`（Linux 调试版 B）

复用 `husec-core` 的隧道服务端与软件认证器；审批在 TTY 交互（显示 RP ID、A 标识、允许粒度三选一）。用于本机回环 e2e 与 CI，不含 GUI。

### 5.5 Android 端

- **Rust 核心接入**：`cargo-ndk` 产出 `arm64-v8a`/`x86_64` 的 `libhusec_core.so`，UniFFI 生成 Kotlin 绑定。
- **前台服务**：承载 QUIC 监听、证书、会话；常驻通知显示"远程认证器运行中"。
- **认证器后端**：Keystore EC P-256（优先 StrongBox，不可用回退 TEE），`setUserAuthenticationRequired(true)` + `setInvalidatedByBiometricEnrollment(true)`；签名用 `BiometricPrompt` + `CryptoObject(Signature)`，实现真正"每次签名级 UV"。
- **UI（Compose）**：审批页（RP ID、请求来源、操作类型、三种授权粒度）、配对页（输入/显示 6 位码）、设备管理（撤销）、审计列表、设置（审批模式、mDNS 开关、端口）。
- **发现**：`NsdManager` 注册 `_remotefido._tcp`（TXT 仅 `ver`/`sid`/`caps`）。

---

## 6. 并发与状态模型

- 每 CTAPHID 通道一个 `CtapSession`，串行处理命令（CTAP 本身按通道串行）。
- 远程操作期间持有 `CancellationToken`；`CTAPHID_CANCEL` 与 `CANCEL` 控制帧双向传播，200ms 内响应。
- 审批等待期间以 80ms 间隔发 `CTAPHID_KEEPALIVE(UPNEEDED)`，避免浏览器超时。
- 会话表与序号状态由 `tokio::Mutex` 保护；网络写入经单一 writer task，保证帧序。
- 所有阻塞路径必须有截止时间（见 PROTOCOL §10），禁止无限等待。

---

## 7. 策略与凭据索引

**单活动认证器语义**：

- `active_backend ∈ {hardware, software, remote}`，持久化在 `state` 表。
- `getInfo` 返回活动后端信息；远程后端在会话建立时缓存 `getInfo`，断线即失效。
- 按 RP 的惰性切换：若 `rp_rules[rp].force_backend` 指向非活动后端，且当前无进行中的 CTAP 操作，则切换活动后端并重建会话；否则 `POLICY_BLOCKED`。
- `makeCredential` 只落到活动后端；写入凭据索引 `credential_id → {backend_type, backend_id, rp_id, created_at, discoverable}`。
- `getAssertion`：有 `allowList` → 按索引判归属；归属后端 ≠ 活动后端 → `CTAP2_ERR_NO_CREDENTIALS` + 审计 `BACKEND_MISMATCH`。无 `allowList` → 仅活动后端且仅当其 `capabilities.rk` 为真。
- `FR-P-004`：创建凭据到远程设备必须先经 本地用户显式授权（CLI 首次确认 + 策略 `allow_remote_create=true`），默认 `false`。

---

## 8. 平台集成

### 8.1 Linux（本地）

| 项 | 方案 |
|---|---|
| 设备节点 | `/dev/uhid`，udev 规则 `KERNEL=="uhid", MODE="0660", GROUP="input"`（复用系统已有组） |
| 服务 | `husecd.service`：`User=root`, `Group=root`（可访问 `/dev/uhid` 与 TPM），`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| 网络桥 | `husec-web-bridge.service`（systemd --user）：普通用户运行 QUIC/TLS 与配对，经本地 socket 与守护进程交互 |
| 状态目录 | `/var/lib/husec`（0700）、`/etc/husec/config.yaml`（0640）、`/run/husec`（0755）、`/var/log/husec` |
| 物理密钥访问 | udev 附加规则将目标 hidraw 授权给 `husec` 组；或 `plugdev` 加入 |
| 证书 | 首次启动用 `rcgen` 生成 P-256 自签证书，存 `/var/lib/husec/identity.pem`（0600） |

### 8.2 Linux 软件后端（TPM 2.0）

1. 首次使用：在 TPM 内创建 SRK（`ESYS_TR_SetAuth` + 所有者层级），并创建一个 `ECC P-256` 受限解密密钥作为封装密钥。
2. 每凭据：在 TPM 内生成 `ECC P-256` 签名密钥，导出 TPM2B_PRIVATE/BLOB 存库（受 SRK 保护，脱离本机不可用）。
3. 签名：`Esys_Sign` 在 TPM 内完成，应用只拿签名结果。
4. UV：主 PIN 经 PBKDF2 派生后作为 TPM 对象 auth，失败计数由 TPM DA 锁定（默认 32 次）实现防爆破。备用 UP 通道：`husecctl` 交互确认（仅 UP，不冒充 UV，若 RP 要求 UV 则返回 `CTAP2_ERR_UV_BLOCKED`）。
5. 无 TPM 时：使用 device-secret + machine-id 派生密钥的 AES-256-GCM 封装文件。
   `key_store: file` 可直接显式选择；`key_store: tpm` 时默认自动回退（`allow_insecure_fallback: true`），
   启动打印警告，并通过 `husecctl confirm-backend` 要求确认。

### 8.3 Android（远程认证端）

| 项 | 方案 |
|---|---|
| minSdk / targetSdk | 29 / 35（FGS 类型与生物识别 API 需 29+） |
| 密钥 | Keystore `EC P-256`，`setIsStrongBoxBacked(true)` 失败自动回退 TEE |
| UV | `BiometricPrompt` + `CryptoObject`，`BIOMETRIC_STRONG | DEVICE_CREDENTIAL` |
| 存储 | Room：`credentials`、`pairings`、`approvals`、`audit` |
| 前台服务 | `FOREGROUND_SERVICE_DATA_SYNC`（编译期若受 Android 15 限制则改 `connectedDevice`，见风险 R-4） |
| 发现 | `NsdManager` 注册 `_remotefido._tcp` |

---

## 9. 配对与信任

1. B 开启配对窗口（120s），显示 6 位码（每 30s 刷新，一次性）。
2. 本地 `husecctl pair start quic://<B>:8443` → 建立 QUIC（首次为"未固定"模式，证书指纹临时接受）。
3. A 输入 6 位码 → 双方基于 **TLS exporter + 双方 nonce + 码** 计算配对证明（详见 PROTOCOL §4），双向校验。
4. 双方展示对端证书指纹（SHA-256/SPKI）供人工核对；B 要求点击确认。
5. 双方写入 `pairings(peer_id, spki_sha256, label, created_at, last_seen)`。
6. 撤销：任一端删除记录；B 撤销后立即关闭该 peer 的全部会话，后续连接返回 `PAIRING_REQUIRED`（AC-010）。

---

## 10. 日志与审计

**审计（必含，SR-009）**：`ts`、`direction`、`peer_id`、`session_id`（十六进制前 8 字节）、`rp_id`、`operation`、`result`、`error_code`、`approval_mode`。

**禁止写入**：私钥、PIN、sharedSecret、生物模板、authData、签名值、clientDataJSON 原文、完整 CTAP 请求/响应载荷（仅记长度与命令码）。

**技术保障**：
- 统一的 `AuditEvent` 结构体，payload 字段类型上就不存在（编译期防误写）。
- `tracing` 过滤器对 `ctap_payload` 级别字段做红线；`tracing` 输出走独立 sink，默认 `info`。
- CI 中执行 SEC-002 扫描脚本：正则匹配 PEM、`pinHash`、`privateKey`、64/96 字节 base64 块。

轮转：按天切割，保留 90 天，单文件上限 20 MiB。

---

## 11. 配置 schema（本地与远程端）

```yaml
# /etc/husec/config.yaml —— 本地
version: 1
virtual_authenticator:
  enabled: true
  transports: ["usb", "internal", "hybrid"]
  max_ctaphid_message: 7609
  approval_keepalive_ms: 80
active_backend: "remote"          # hardware | software | remote
policy:
  allow_remote_create: false
  fallback_order: ["remote", "software", "hardware"]
  rp_rules:
    "example.com": { allow_remote: true, require_uv: true }
discovery:
  mdns_enabled: true
  service_type: "_remotefido._tcp.local"
manual_peers:
  - id: "remote-study"
    endpoint: "quic://192.168.1.20:8443"
    pinned_spki_sha256: "base64:..."
tunnel:
  max_frame_payload: 32768
  idle_timeout_s: 300
  session_max_s: 43200
  bridge_socket: "/run/husec/web-bridge.sock"
software:
  key_store: "file"               # file（默认）| tpm
  allow_insecure_fallback: true
storage:
  state_dir: "/var/lib/husec"
  audit_dir: "/var/log/husec"
```

```yaml
# /etc/husec/remote.yaml —— 远程认证端（Linux 调试版）
version: 1
listen: "0.0.0.0:8443"
identity: "/var/lib/husec-remote/identity.pem"
max_frame_payload: 32768
idle_timeout_s: 300
approval:
  mode: "per_request"             # per_request | per_session | remember
  show_rp_id: true
  timeout_s: 60
backends:
  software:
    enabled: true
    key_store: "os_keychain"      # Linux: tpm2；Android: keystore
  hardware:
    enabled: false                # P1
discovery:
  mdns_enabled: true
  service_type: "_remotefido._tcp.local"
storage:
  state_dir: "/var/lib/husec-remote"
  audit_dir: "/var/log/husec-remote"
```

配置解析：未知字段报错（防拼写错误导致安全项静默失效）；`version` 不匹配拒绝启动。

---

## 12. 里程碑

| 里程碑 | 交付物 | 验收映射 | 退出条件 |
|---|---|---|---|
| **M1** | `husec-core` 帧/错误码/CBOR；`husecd` uhid + CTAPHID；物理后端（libfido2）；TPM 软件后端；`husecctl status/selftest` | AC-001、AC-006、AC-007 | `fido2-cred`/`fido2-assert` 对虚拟 hidraw 成功；拔密钥返回 `CTAP1_ERR_OTHER` 且不挂起；密钥扫描无明文私钥 |
| **M2** | QUIC 传输 + 证书固定 + 会话绑定；DATA/CONTROL 帧；远程后端；`husec-remote` 最小服务端 | AC-002、AC-003、SEC-001 | 本地↔远程完成注册与断言；tcpdump/tshark 无明文 CTAP 字段 |
| **M3** | 序号与重放拒绝、上下文交叉校验、远程端独立 UV/UP、审批 UI、取消与超时 | AC-004、AC-005、SEC-003、SEC-005 | 伪造批准标志被拒；重复/跳号/跨 RP 帧被拒并关闭会话 |
| **M4** | mDNS、配对（6 位码 + 固定）、撤销、策略引擎、审计日志、`husecctl` 全命令 | AC-008、AC-009、AC-010 | 伪造 mDNS 候选不获信任；撤销后旧会话立即失效 |
| **M5** | Android App 全功能、release APK、`.deb` + systemd + udev、e2e/安全测试套件、AC/SEC 报告 | 全量 | 全部 AC/SEC 通过，报告归档 `docs/acceptance/` |

---

## 13. 测试策略

| 层级 | 内容 | 工具 |
|---|---|---|
| 单元 | 帧编解码、长度上限、序号窗口、CBOR 严格解析、AAD 交叉校验、HKDF 向量 | `cargo test` |
| 协议一致性 | 双 `husec-core` 回环；错误路径（版本降级、握手篡改、证书指纹不符） | `tests/vectors` |
| 集成 | `husec-remote` + `husecd` 在本机通过 `quic://127.0.0.1` 完整流程 | `tests/e2e` |
| 端到端 | 真实浏览器/libfido2 对虚拟 hidraw 的注册与断言 | `fido2-cred`、`fido2-assert`、Playwright(Chromium) |
| 安全 | 重放、乱序、跨 RP、超长帧、伪造批准、撤销后重连、密钥脱机 | `tests/security` |
| 静态 | `cargo clippy -D warnings`、`cargo deny`（依赖许可/漏洞）、`detekt`/`ktlint` | CI |
| 日志 | SEC-002 红线扫描 | `tests/security/scan_logs.sh` |

**负面用例清单（对应 SEC-003）**

| ID | 场景 | 期望 |
|---|---|---|
| N-01 | 重放上一帧 seq | `REPLAY_DETECTED` + 关闭会话 + 审计 |
| N-02 | seq 跳号 | `SEQ_GAP` + 关闭会话 |
| N-03 | `rp_id_hash` 与 CTAP 内容不一致 | `CONTEXT_MISMATCH` + 拒绝签名 |
| N-04 | 版本字段改为 0/2 | `VERSION_MISMATCH` + 关闭 |
| N-05 | 帧长 > `max_frame_payload` | `FRAME_TOO_LARGE` |
| N-06 | A 声明 `uv_done=true` 但 B 未完成本地 UV | 拒绝签名（AC-004） |
| N-07 | 撤销配对后发帧 | `PAIRING_REQUIRED`（AC-010） |
| N-08 | 会话空闲超时后继续发帧 | `SESSION_EXPIRED`，必须重新握手（AC-009） |
| N-09 | 未固定指纹的对端 | 握手失败，不落库 |
| N-10 | 认证中拔出物理密钥 | `CTAP1_ERR_OTHER`，会话清理，不挂起（AC-006） |

---

## 14. 风险与缓解

| ID | 风险 | 影响 | 缓解 |
|---|---|---|---|
| R-1 | `uhid` 需要特权；不同内核版本 HID 行为差异 | 浏览器可能枚举不到设备 | 在 Debian 12 / Ubuntu 22.04+ 实测；`selftest` 子命令自检枚举；文档写明 udev 规则 |
| R-2 | 浏览器按 AAGUID 缓存凭据信息 | 切换活动后端后旧凭据行为异常 | v1 明确"切换需用户显式操作"，切换时提示需重新注册；凭据索引保留归属 |
| R-3 | Android 前台服务限制（Doze、FGS 类型审查） | 后台长连接被断 | FGS + 常驻通知；屏幕熄灭后允许断连并按需重连；文档说明"需保持 App 运行" |
| R-4 | Android 15/16 对 `dataSync` FGS 的限制 | 服务被系统终止 | 编译期为 `connectedDevice`，保留切换开关；上线前实测 |
| R-5 | `quinn` 未暴露 TLS exporter | 会话绑定无法实现 | 通过 rustls `Connection::export_keying_material` 取；若不可达则退化为 HKDF(双方 nonce) 并记录偏差 |
| R-6 | UniFFI 跨平台类型复杂度 | Android 集成成本上升 | 仅导出扁平结构（bytes/struct/enum），不导出 trait |
| R-7 | TPM 在容器/虚拟化不可用 | CI 无法测软密钥 | `sw-fallback` feature + 显式开关，CI 仅跑 fallback 并标注 |
| R-8 | 自签证书轮换导致配对失效 | 用户需重配对 | 证书与配对记录同生命周期；`husecctl peers rekey` 引导重新配对 |
| R-9 | libfido2 枚举到自建 uhid 设备形成回环 | 无限递归/卡死 | 按 VID/PID/序列号以及 `/sys` 路径排除；启动时断言"物理后端设备集合不含自身" |

---

## 15. 待你确认的次要项

以下我按括号内默认值执行，如不同意请指出：

1. Android `minSdk 29` / `targetSdk 35`（默认）
2. `.deb` 目标发行版 Debian 12 / Ubuntu 22.04+（默认）
3. 项目许可证：Apache-2.0（默认）
4. 二进制/包名：`husecd`、`husecctl`、`husec-remote`、`dev.husec.authenticator`（默认）
5. mDNS 用 `mdns-sd`（默认，无 avahi 依赖）
6. 审计保留 90 天、单文件 20 MiB（默认）
7. 初始化 git 并按里程碑分批提交（默认）
8. 是否需要在 M5 额外提供 Docker/CI 配置（默认提供 GitHub Actions 模板）
