# RemoteFIDO（husec）开发手册

- 适用版本：0.1.x
- 当前验证环境：Linux、Rust 1.100.0
- 相关文档：
  - [用户手册](USER_MANUAL.md)
  - [设计与需求](DESIGN.md)
  - [实现计划与偏差](PLAN.md)
  - [隧道协议规格](PROTOCOL.md)
  - [验收对照](ACCEPTANCE.md)

---

## 1. 项目定位

RemoteFIDO 是一个跨网络 FIDO2 认证系统：

- **本地 守护进程**（`husecd`）：可以 root 运行，通过内核 `uhid` 暴露标准 CTAP2
  虚拟认证器；只处理本地设备、策略、审批、审计和本地后端。
- **本地 网络桥**（`husec-web-bridge`）：普通用户运行，负责 QUIC/TLS、配对握手和
  远程 CTAP 转发；通过 `0660 root:input` 的本地 socket 与 `husecd` 交互。
- **远程认证端**：远程认证器，生产形态为 Android，另提供 Linux 调试版 `husec-remote`。
- **共享核心**：`husec-core` 提供隧道、CTAP2、密码学、策略、存储和审计。

核心目标不是“模拟一个 USB 设备”，而是让浏览器和 `libfido2` 认为它面对的是标准认证器，同时把认证决策保留在远程认证端 的安全边界内。

---

## 2. 总体架构

```text
浏览器 / libfido2
        │  /dev/hidrawN（UHID + CTAPHID）
        ▼
┌──────────────────────── 本地：husecd（root） ───────────────────┐
│  uhid.rs(uhid-virt) ──► hid.rs ──► va.rs（VirtualAuthenticator）  │
│                                  │                               │
│                          PolicyEngine                             │
│                                  │                               │
│             ┌────────────────────┼────────────────────┐           │
│             ▼                    ▼                    ▼           │
│        硬件后端            软件后端            远程后端             │
│         hidraw              TPM/文件封装      本地 socket 客户端    │
│             │                    │                    │           │
│             └────────────────────┴──────────────► IPC/审计          │
└──────────────────────────────────────────────────────┼────────────┘
                          /run/husec/web-bridge.sock   │
                                  0660 root:input      │
                                                       ▼
┌──────────────────────── 本地：husec-web-bridge（普通用户）───────┐
│  本地 socket 服务 ──► QUIC 客户端 / 配对 / CTAP 转发               │
└──────────────────────────────────────────────────────┼────────────┘
                                                       │ QUIC + TLS 1.3
                                                       ▼
┌──────────────────────── 远程认证端 ──────────────────────────────────┐
│ Android App / husec-remote                                            │
│  tunnel/server.rs ──► 审批 ──► CTAP2 引擎 ──► Keystore/软件密钥   │
│       │                                                         │
│       └── 本地 UP/UV、上下文校验、序号校验、审计                  │
└──────────────────────────────────────────────────────────────────┘
```

### 关键不变量

1. **A 不修改 CTAP payload**：A 只读取命令码、`rp.id`、`allowList[].id` 用于路由和上下文绑定。
2. **B 是安全边界**：B 必须重新计算 `rp_id_hash` / `cred_id_hash`，不能信任 A 自报的上下文。
3. **UV/UP 由 B 本地决定**：A 的 `uv_hint` 不能作为 B 的批准依据。
4. **会话绑定到 TLS 通道**：TLS exporter + 双方 nonce 派生 `session_id`，帧不能跨会话重用。
5. **序号严格递增**：重复、跳号、跨会话帧必须关闭连接并审计。
6. **CBOR 严格规范编码**：拒绝非规范编码，避免同一语义的多种编码。
7. **审计不含秘密**：不记录私钥、PIN、签名原文、完整 payload 或生物特征。
8. **单一活动认证器**：`getInfo`、`makeCredential`、`reset`、`clientPIN` 只作用于活动后端。
9. **网络与特权分离**：root 守护进程不建立 QUIC 连接、不解析网络数据；网络侧由普通用户
   运行的 `husec-web-bridge` 承担，信任数据（地址、指纹、超时）由守护进程下发。
10. **密钥库可降级但需确认**：`file` 后端是受支持的生产选项；TPM 不可用时默认自动回退，
    并由 `husecctl confirm-backend` 记录用户确认。

---

## 3. 仓库结构

```text
husec/
├── Cargo.toml                  # Rust workspace
├── crates/
│   ├── husec-core/             # 共享核心
│   │   └── src/
│   │       ├── proto/          # 帧、控制消息、序号
│   │       ├── ctap/           # CBOR、元数据、状态码
│   │       ├── ctaphid.rs      # CTAPHID 分片
│   │       ├── transport/      # QUIC、证书固定、身份
│   │       ├── tunnel/         # 客户端、服务端、审批接口
│   │       ├── authn/          # CTAP2 引擎、PIN、密钥库
│   │       ├── backend/        # 后端 trait 与本地后端
│   │       ├── policy.rs       # 策略选择
│   │       ├── store/          # SQLite 应用存储
│   │       ├── audit.rs        # JSONL 审计
│   │       ├── ffi.rs          # UniFFI Android 接口
│   │       └── mdns.rs         # mDNS 发布/发现
│   ├── husecd/                 # 本地 守护进程
│   │   └── src/
│   │       ├── uhid.rs         # /dev/uhid（uhid-virt 安全封装）
│   │       ├── bridge.rs       # 用户级 web-bridge socket 与 RPC
│   │       ├── hid.rs          # CTAPHID 通道/报告处理
│   │       ├── va.rs           # 虚拟认证器、审批、后端分发
│   │       ├── daemon.rs       # 控制面状态
│   │       ├── ipc.rs          # Unix socket JSON 控制面
│   │       ├── backends/       # 硬件、软件、远程后端
│   │       └── discovery.rs    # mDNS 候选
│   ├── husecctl/               # 本地 CLI
│   ├── husec-web-bridge/       # 普通用户运行的网络桥（QUIC/TLS、配对、转发）
│   └── husec-remote/                # Linux 调试版远程认证端
├── android/                    # Android App（Kotlin + Compose + JNI/UniFFI）
├── packaging/
│   ├── deb/                    # Debian 包模板
│   └── arch/                   # Arch 打包：PKGBUILD、husec.install、
│                               #          sysusers/tmpfiles
├── tests/
│   ├── e2e/                    # 回环、完整隧道 CTAP
│   └── security/               # 抓包、日志扫描
└── docs/                       # 需求、计划、协议、验收、手册
```

---

## 4. 模块职责

### 4.1 `husec-core`

| 模块 | 职责 |
|---|---|
| `proto::frame` | 长度前缀帧、版本来、帧类型、payload 上限 |
| `proto::control` | CBOR 控制消息编解码、配对/会话消息 |
| `proto::session` | `SeqSend` / `SeqRecv` 序号窗口 |
| `transport` | QUIC endpoint、TLS 1.3、证书固定、SPKI 指纹、exporter |
| `tunnel::client` | 本地连接、配对、会话、同步等待和超时 |
| `tunnel::server` | 远程端握手、配对、会话循环、审批和 CTAP 调用 |
| `ctap::cbor` | 严格 CBOR 解析、规范编码、辅助读取 |
| `ctap::meta` | 只读提取命令、RP、allowList |
| `ctap::status` | CTAP 状态码和响应构造 |
| `ctaphid` | 64 字节报告、INIT/MSG/CANCEL/KEEPALIVE |
| `authn` | CTAP2 引擎：makeCredential、getAssertion、clientPIN、reset |
| `authn::keystore` | `file` 软件密钥、COSE 公钥表示 |
| `authn::pin` | pinUvAuthProtocol 1/2、重试计数、PIN 策略 |
| `backend` | `AuthenticatorBackend` trait、本地引擎适配器 |
| `policy` | 活动后端、RP 规则、回退、远程创建限制 |
| `store` | SQLite：设置、配对、记忆授权 |
| `audit` | 固定字段 JSONL 审计，按日轮转和保留 |
| `ffi` | UniFFI 导出：Android 服务、审批队列、密钥回调 |
| `mdns` | 服务发布/浏览，仅用于发现 |

### 4.2 `husecd`

- `uhid.rs`：用 `uhid-virt` 注册 FIDO HID 设备；只负责报告描述符、事件映射和
  64 字节报文对接，不手写 `uhid_event` 结构体布局。
- `hid.rs`：按通道组装 CTAPHID 包，处理 INIT/PING/MSG/CANCEL/KEEPALIVE。
- `va.rs`：解析最小元数据，调用策略，执行本地审批，再分发到后端。
- `daemon.rs`：共享状态、状态查询、后端切换、策略修改、配对、审计尾部、
  文件后端降级确认。
- `ipc.rs`：`/run/husec/control.sock`，每行一个 JSON 请求/响应。
- `bridge.rs`：监听 `/run/husec/web-bridge.sock`，管理用户级网络桥连接并做请求/响应。
- `backends/hw.rs`：通过 hidraw 直接与物理安全密钥进行 CTAPHID 交互。
- `backends/sw.rs`：构造本地软件认证器；优先 TPM，默认自动回退到文件封装，
  并返回实际生效的密钥库。
- `backends/remote.rs`：把远程操作转成本地 socket RPC，不持有 QUIC 连接。
- `discovery.rs`：mDNS 候选列表，不建立信任。

### 4.3 `husecctl`

纯 Unix socket 客户端：

- 全局 `--socket`，默认 `/run/husec/control.sock`，支持 `HUSEC_SOCKET`
- 将子命令转换成 JSON 请求
- 只负责展示，不直接访问状态目录或数据库

当前控制面命令：

```text
ping, status, backends, switch, policy, policy_set,
peers, revoke, pair, approve_list, approve, confirm_backend,
discovery, devices, selftest, audit_tail
```

调试原始请求：

```bash
husecctl raw '{"cmd":"status"}'
```

### 4.4 `husec-remote`

- 复用 `husec-core` 的服务端、认证器引擎、SQLite 和审计。
- 通过 TTY 完成审批和配对确认。
- `HUSEC_REMOTE_AUTO_APPROVE=1` 只用于自动化测试。
- `husec-remote` 是调试实现，不是生产级 Android 替代品。

### 4.5 `husec-web-bridge`

普通用户运行的独立进程，承担所有网络侧工作：

- 连接 `/run/husec/web-bridge.sock`（失败则每 500ms 重试）；
- 按守护进程下发的 `endpoint` / 固定指纹 / 超时建立 QUIC + TLS 1.3 会话；
- 执行配对证明、远程 `getInfo`/`makeCredential`/`getAssertion` 转发；
- 不持久化状态、不做策略决定、不直接访问 `/dev/uhid`。

身份私钥来自 root 守护进程生成的 `/var/lib/husec/identity.pem`
（`0640 root:input`）。

### 4.6 Android

- Kotlin/Compose 负责 UI、审批轮询、前台服务。
- `PlatformKeyStore` 回调到 Android Keystore/StrongBox。
- 签名时使用 `BiometricPrompt` + `CryptoObject` 实现每次签名级 UV。
- Rust 核心通过 UniFFI 生成的 Kotlin 绑定调用。

---

## 5. 协议实现要点

完整规格见 [PROTOCOL.md](PROTOCOL.md)。实现时至少关注以下内容。

### 5.1 传输

- 仅 QUIC（UDP），TLS 1.3。
- 证书固定使用 SPKI SHA-256。
- 禁用 0-RTT 和会话恢复。
- ALPN 固定。
- 应用层不重复 AEAD；QUIC 已提供完整性和机密性。
- 应用层用 TLS exporter 派生会话绑定。

### 5.2 会话

- 双方交换 nonce，结合 exporter 派生 `session_id` 和 `auth_tag`。
- 每方向严格 `seq + 1`。
- 重复序号返回 `REPLAY_DETECTED`；跳号返回 `SEQ_GAP`；均关闭会话。
- 绝对生命周期和空闲超时都会使会话失效。
- 会话失效后不得重用序号或密钥。

### 5.3 帧

- 帧头包含版本、类型、会话 ID、序号、长度和上下文。
- 版本不匹配拒绝。
- payload 上限受配置约束，当前范围 `1024..262144`。
- `aad_flags`/上下文是 远程端交叉校验字段，不是独立 AEAD tag。

### 5.4 配对

- B 打开 120 秒配对窗口，生成一次性 6 位码。
- A 首次连接时临时接受证书，随后通过配对证明绑定。
- 证明是 side-bound；A 和 B 不能互相重放。
- 配对成功后保存 `peer_id` 和 SPKI 指纹。
- 撤销后旧会话立即失效。

### 5.5 远程端校验顺序

B 不应先签名再校验上下文。推荐顺序：

1. 会话、版本、序号
2. 配对和权限
3. 严格 CBOR 解析
4. 重算 RP/凭据哈希并与帧上下文比较
5. 本机审批/UP
6. 需要时本机 UV
7. 调用认证器引擎
8. 记录审计并回包

### 5.6 错误映射

- 隧道错误使用 `TunnelError`。
- A 将后端不可用映射到 `CTAP1_ERR_OTHER` 等 CTAP 状态。
- 策略拒绝不能静默回退到其他后端；只有“不可用”才允许按策略回退。
- 具体错误码见 `proto/error`、`ctap/status` 和 [PROTOCOL.md](PROTOCOL.md) §9。

---

## 6. 构建

### 6.1 依赖

Linux 构建需要：

- 较新的稳定 Rust 工具链和 Cargo
- `pkg-config`
- TPM2 开发库（`tss2-esys`、`tss2-tctildr`、`tss2-mu`）
- `rustfmt`、`clippy`（开发检查）
- 可选：`libfido2` 工具、`tshark`、Python 3 + `cbor2`/`cryptography`（测试）

Arch：

```bash
sudo pacman -S rust cargo pkgconf tpm2-tss
```

Debian/Ubuntu：

```bash
sudo apt install build-essential pkg-config libtss2-dev
```

### 6.2 Linux 构建

```bash
cargo build --release
```

按包构建：

```bash
cargo build --release -p husecd -p husecctl -p husec-remote -p husec-web-bridge
```

无 TPM 的调试构建：

```bash
cargo build -p husecd --no-default-features
```

此时 TPM 特性不存在，默认配置会按 `allow_insecure_fallback: true` 回退到文件后端；
若显式设置 `false`，启动会失败。

`uhid` 事件布局由 `uhid-virt`（依赖 `uhidrs-sys`）提供，新增依赖会触发
`bindgen`/`clang` 构建，需要系统安装 `clang`/`libclang`。

### 6.3 Rust 质量门禁

提交前至少执行：

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

如果工具链缺少组件：

```bash
rustup component add rustfmt clippy
```

### 6.4 Android 构建

前提：

- JDK 17+（当前项目已配置 `kotlin.compiler.execution.strategy=in-process`，避免 JDK 27 下 Kotlin daemon 兼容问题）
- Android SDK：platform 35、build-tools 35
- NDK 27
- Rust Android targets
- `cargo-ndk`

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
cd android
./gradlew assembleDebug
```

生成：

```text
android/app/build/outputs/apk/debug/app-debug.apk
```

修改 UniFFI 接口后重新生成 Kotlin 绑定：

```bash
cd android
./gradlew uniffiBindings
```

等价的直接命令：

```bash
cargo build --release -p husec-core --features ffi
cargo run --release -p husec-core --features ffi --bin uniffi-bindgen -- \
  generate --library target/release/libhusec_core.so \
  --language kotlin --out-dir android/app/src/main/java
```

### 6.5 打包

Arch：

```bash
cd packaging/arch
makepkg -si
```

当前 `PKGBUILD` 使用：

```bash
options=('!lto' '!debug')
```

原因：

- Arch 默认 LTO 与当前 `ring` / bundled SQLite 链接方式存在兼容问题；
- 禁用 debug 子包，避免无调试符号时生成无效 debug 包。

Debian：

```bash
./packaging/deb/build.sh 0.1.0
```

需要 `dpkg-deb`。

---

## 7. 测试

### 7.1 自动化测试

```bash
# Rust 单元/协议测试
cargo test --workspace

# 只跑核心
cargo test -p husec-core
```

当前核心测试约 18 个，覆盖：

- 帧版本、标志和上限
- 序号窗口、重放和跳号
- 规范 CBOR
- 策略的远程创建限制和 RP 禁止
- 配对证明的 side-bound 性质
- 会话绑定依赖 exporter
- CTAP2 makeCredential/getAssertion
- 审计不含敏感字段

### 7.2 端到端

回环配对和远程 getInfo：

两个脚本都会同时启动 `husecd` 与普通用户运行的 `husec-web-bridge`，
并通过 `tunnel.bridge_socket` 指向临时 socket。

```bash
bash tests/e2e/loopback.sh
```

完整隧道 CTAP2，包含 makeCredential、getAssertion 和签名验证：

```bash
bash tests/e2e/tunnel_ctap.sh
```

`tunnel_ctap.sh` 依赖：

- `/dev/uhid` 可创建虚拟认证器
- Python 3
- `cbor2`
- `cryptography`
- `sqlite3`

它会断言：

- 凭据只写入远程认证端
- 本地 本地凭据数为 0
- 返回签名可以用凭据公钥验证

### 7.3 安全测试

QUIC 抓包明文检查：

```bash
sudo tests/security/pcap_check.sh
```

日志敏感信息扫描：

```bash
sudo tests/security/scan_logs.sh /var/log/husec
```

`scan_logs.sh` 在目录不存在时返回失败，不能把“目录不存在”当作通过。

### 7.4 libfido2 手工互操作

```bash
fido2-cred -M -i params -o cred.out /dev/hidrawN
fido2-cred -V -i cred.out -o cred.pem
fido2-assert -G -i assert_in -o assert.out /dev/hidrawN
fido2-assert -V -i assert.out cred.pem
```

### 7.5 必须补充的环境测试

- Android 真机：Keystore/StrongBox、生物识别、前台服务生命周期
- 实体 USB 安全密钥：热拔插、真实 UP/UV
- 真实 TPM：创建密钥、签名、PIN 失败计数
- 多网卡/IPv6 mDNS
- 抓包权限和 CI 环境

---

## 8. 配置与验证规则

配置结构在 `crates/husec-core/src/config.rs`。修改配置字段时：

1. 保持 `#[serde(deny_unknown_fields)]`，避免拼写错误静默失效。
2. 为新增字段提供 `#[serde(default = "...")]` 或明确默认值。
3. 在 `validate_a()` / `load_b()` 中增加边界校验。
4. 更新：
   - `docs/USER_MANUAL.md`
   - 示例配置
   - 相关测试
5. 运行旧配置兼容性检查。

当前 A 配置关键约束：

- `virtual_authenticator.max_ctaphid_message <= 7609`
- `tunnel.max_frame_payload` 在 `1024..=262144`
- `manual_peers[].endpoint` 必须以 `quic://` 开头
- 指纹必须可解析为 32 字节
- `tunnel.bridge_socket` 默认为 `/run/husec/web-bridge.sock`
- `software.key_store` 接受 `file`/`tpm`，默认 `file`；未知值直接报错
- `software.allow_insecure_fallback` 默认 `true`，只控制 TPM→文件后端的自动回退

### 8.1 控制面 JSON

控制面使用 Unix socket，每行一个 JSON 对象。

状态：

```json
{"cmd":"status"}
```

切换后端：

```json
{"cmd":"switch","backend":"remote"}
```

配对：

```json
{"cmd":"pair","endpoint":"quic://127.0.0.1:8443","code":"123456","peer_id":"remote","label":"远程认证端"}
```

确认文件后端降级：

```json
{"cmd":"confirm_backend"}
```

`status` 额外返回 `web_bridge_connected`、`web_bridge_socket`、
`software_key_store`、`file_backend_fallback`、`file_backend_confirmed`。

原始请求：

```bash
husecctl raw '{"cmd":"status"}'
```

修改控制面命令时必须同步：

- `ipc.rs::dispatch`
- `husecctl` 的请求构造和展示
- 本文档和用户手册

---

## 9. 如何新增后端

### 9.1 实现接口

在 `husec-core/src/backend/mod.rs` 中实现：

```rust
impl AuthenticatorBackend for MyBackend {
    fn kind(&self) -> BackendKind { ... }
    fn caps(&self) -> BackendCaps { ... }
    fn get_info(&self) -> BoxFuture<'_, Result<Vec<u8>, BackendError>> { ... }
    fn handle_raw<'a>(&'a self, raw: &'a [u8])
        -> BoxFuture<'a, Result<Vec<u8>, BackendError>> { ... }
    fn make_credential<'a>(&'a self, raw: &'a [u8])
        -> BoxFuture<'a, Result<Vec<u8>, BackendError>> { ... }
    fn get_assertion<'a>(&'a self, raw: &'a [u8])
        -> BoxFuture<'a, Result<Vec<u8>, BackendError>> { ... }
    fn cancel(&self) -> BoxFuture<'_, Result<(), BackendError>> { ... }
}
```

要求：

- `raw` 必须原样转发，不得改写 CTAP 字段。
- 返回体必须包含 CTAP 状态字节。
- 不可用必须返回 `BackendError::Unavailable`，以便策略决定是否回退。
- 策略拒绝、上下文错误、用户拒绝不能伪装成“不可用”。
- 取消操作必须在合理时间内响应。

### 9.2 注册和策略

1. 在 `BackendKind` 中增加枚举值，更新 `name()` / `parse()`。
2. 在 `husecd/src/main.rs` 的 `backends` 集合中注册。
3. 检查 `PolicyEngine` 的回退和 RP 规则。
4. 更新配置校验、用户手册和控制面说明。
5. 增加单元测试和回环/e2e 测试。

---

## 10. 安全开发规范

### 10.1 代码

- 不在日志中输出 payload、PIN、私钥、签名原文或生物特征。
- 处理不可信输入前先做长度/深度/类型校验。
- CBOR 必须走规范编码校验路径。
- 帧和 CTAPHID 解析避免整数溢出和越界索引。
- 会话关闭后不得再使用其序号、密钥或回调上下文。
- 本地审批结果只能来自明确的 `ApprovalOutcome`，不能从 A 的提示推导。
- 新增密码学调用时优先复用现有 `crypto` 原语，不自行拼接 AEAD/HKDF。
- 私钥、PIN、shared secret 使用后及时清零。
- 特权进程只处理本地设备与策略；不要把网络解析重新塞回 root 守护进程。
- 守护进程与网络桥之间不传递长期秘密；信任数据（地址、固定指纹）只由守护进程下发。
- 网络桥不得写入状态目录或审计库；审计只由守护进程执行。
- 审批结果必须区分“用户允许”和“UV 已完成”：`LocalApprovalResult.uv_verified`
  只由研发用 `AutoApprover` 置真；TPM 后端必须由后端用 PIN 再校验一次。
- file 后端没有独立 UV 载体：`uv_by_approval=true` 时，用户显式 `allow` 即视为 UV
  已完成。这是有意的降级，不要把它扩展到 TPM/远程后端。
- 同一认证器一次只允许一个进行中的审批：新请求应返回
  `CTAP2_ERR_OPERATION_PENDING`，不能把旧审批顶掉。
- 审批项在请求方放弃（future 被 drop）后必须可被清理，避免永久 BUSY。
- 修改 socket 权限时必须保持 `0660 root:input`，并确保 `/run/husec` 不可被普通用户替换。
- `input` 组是当前权限模型的可信边界：它可访问 `/dev/input/event*`、
  `/dev/uhid`、网络桥 socket 与身份私钥。任何扩大该组权限的改动都需要重新评估。

### 10.2 测试

新增安全相关代码时至少考虑：

- 畸形长度和超限帧
- 重复/乱序/跨会话序号
- 非规范 CBOR
- RP/凭据上下文不一致
- 审批拒绝、超时、取消
- 后端不可用与策略拒绝的区分
- 会话关闭后的资源释放
- Android JNI 引用和线程生命周期

建议后续引入：

- `cargo fuzz` 对 CBOR、帧、CTAPHID 做模糊测试
- `cargo deny` / 依赖审计
- `loom` 或并发压力测试
- 真实网络丢包、乱序和重连测试

### 10.3 依赖

当前核心依赖的安全敏感项：

- `quinn` / `rustls` / `ring`：QUIC、TLS、密码学
- `p256` / `ecdsa`：ES256
- `aes-gcm` / `cbc` / `hkdf` / `hmac`：PIN 和会话相关
- `rusqlite`：本地状态
- `tss-esapi`：TPM2
- `uniffi`：Android 绑定
- `uhid-virt` / `uhidrs-sys`：内核 UHID 事件布局（避免手写 unsafe 结构体偏移）

升级依赖后必须重新运行完整测试、e2e 和 Android 构建；涉及 TLS/QUIC/密码学的升级还应重新做抓包和协议互操作验证。

---

## 11. 发布检查清单

### Rust / Linux

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo build --release`
- [ ] `tests/e2e/loopback.sh`
- [ ] `tests/e2e/tunnel_ctap.sh`
- [ ] `tests/security/scan_logs.sh`
- [ ] 视环境执行 `tests/security/pcap_check.sh`
- [ ] 使用 `--check-config` 校验示例配置
- [ ] 启动日志出现 `UHID_START`
- [ ] `husecctl status` 显示 `Web 网络桥：已连接`
- [ ] `/run/husec/web-bridge.sock` 为 `0660 root:input`
- [ ] `/var/lib/husec/identity.pem` 为 `0640 root:input`
- [ ] 文件后端降级后出现确认提示，`husecctl confirm-backend` 可消除

### Android

- [ ] `./gradlew assembleDebug`
- [ ] UniFFI 绑定已重建
- [ ] 真机安装、配对、审批、生物识别
- [ ] Keystore/StrongBox 签名验证
- [ ] 前台服务重启和会话失效行为

### 打包

- [ ] Arch：`cd packaging/arch && makepkg -si` 成功
- [ ] Debian：`./packaging/deb/build.sh` 成功
- [ ] systemd unit 语法和权限检查
- [ ] udev 规则在目标系统生效
- [ ] 配置文件作为备份文件保留
- [ ] 版本号、`Cargo.toml`、PKGBUILD、Debian control 一致

### 安全

- [ ] 远程创建默认仍为关闭
- [ ] `auto_approve` 未在生产配置启用
- [ ] 审计日志不含敏感字段
- [ ] 配对撤销可使旧会话失效
- [ ] 没有把 `input` 组或 root 作为默认运行方式

---

## 12. 已知缺口

- 当前核心测试数量有限，覆盖范围主要集中在协议和本地引擎。
- Android 真机上的 Keystore/StrongBox 和生物识别仍需最终验收。
- 实体安全密钥热拔插和真实 TPM 签名需要在对应硬件上验证。
- mDNS 多网卡/IPv6 场景未完全覆盖。
- 抓包脚本依赖 `tshark` 和特权，未纳入普通 CI。
- `husecd` 的部分平台/未来控制面接口暂未被使用，`main.rs` 中存在 `#![allow(dead_code)]`；新增功能时应优先接入真实路径，而不是继续扩大该例外。
- 网络桥与守护进程之间的本地 RPC 目前没有独立认证，完全依赖 `input` 组与 socket 权限；
  这是当前权限模型的已知边界。
- `uhid-virt` 0.0.8 在解码 `GetReport`/`SetReport` 时用 `transmute` 映射 `rtype`，
  其枚举判别值与内核顺序不一致，且非法值属于未定义行为；当前实现不依赖该字段。
- 网络桥以普通用户运行时需要可读的身份私钥，因此 `input` 组成员可读取本地 的身份。
