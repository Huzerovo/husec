# RemoteFIDO（工作名 husec）

跨网络 FIDO2 认证软件：在 **Linux 本地** 暴露标准 CTAP2 虚拟认证器，
把请求按策略路由到本地物理安全密钥、TPM 软件密钥，或经 **QUIC + TLS 1.3** 隧道
转发到 **远程认证端**（Android 或 Linux 调试版）；三条路径对浏览器完全一致。

> 本软件**不声称**通过 FIDO 联盟认证。mDNS 仅用于发现候选，不作为身份依据。

设计文档：`docs/DESIGN.md`（需求）、`docs/PLAN.md`（实现计划）、`docs/PROTOCOL.md`（协议规格）。
使用与开发文档：`docs/USER_MANUAL.md`（部署与运维）、`docs/DEVELOPER_MANUAL.md`（架构、构建与测试）。

---

## 1. 组成

| 组件 | 说明 |
|---|---|
| `husec-core` | 共享核心：隧道帧、会话绑定、CTAP2 引擎（最小集）、认证器后端抽象、SQLite、审计 |
| `husecd` | 本地守护进程（Linux，可 root 运行）：`/dev/uhid` 虚拟 HID + CTAPHID、策略路由、物理/TPM 后端、控制面 |
| `husec-web-bridge` | 普通用户运行的网络桥：QUIC/TLS、配对握手、远程 CTAP 转发，经本地 socket 与 `husecd` 交互 |
| `husecctl` | 本地控制 CLI：状态、后端切换、配对、审批、审计、自检 |
| `husec-remote` | 远程认证端 Linux 调试版（TTY 审批），用于联调与自动化测试 |
| `android/` | 远程认证端 Android App（Kotlin + Compose + Keystore/StrongBox + 生物识别） |

数据流：

```text
浏览器 → /dev/hidrawN（虚拟 CTAP2）→ husecd（root）
    ├─ 物理密钥：hidraw + CTAPHID 直连
    ├─ 软件密钥：TPM2 内生成/签名；无 TPM 时默认自动回退到平台绑定封装文件
    └─ 远程：本地 socket → husec-web-bridge（普通用户）→ QUIC → 远程认证端
```

## 2. 快速开始（本地）

```bash
# 1) 安装依赖（Debian/Ubuntu）
sudo apt install libtss2-esys-3.0.2-0 libudev1 tpm2-tools

# 2) 编译
cargo build --release

# 3) 加载 uhid，并使用系统已有的 input 组（不新增用户/组）
sudo modprobe uhid
sudo install -m644 packaging/deb/husec/lib/udev/rules.d/60-husec.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
# 需要以非 root 运行 husecd 时，把该用户加入 input 组；root 运行则不需要。

# 4) 启动守护进程（root 可访问 /dev/uhid；网络侧不在该进程内）
sudo mkdir -p /var/lib/husec /var/log/husec
sudo ./target/release/husecd --config /etc/husec/config.yaml

# 5) 以普通用户启动网络桥（需要能读取 /var/lib/husec/identity.pem）
systemctl --user start husec-web-bridge.service
# 开发时可直接运行：
#   ./target/release/husec-web-bridge --socket /run/husec/web-bridge.sock \
#       --identity /var/lib/husec/identity.pem
```

另一个终端：

```bash
husecctl status
husecctl selftest          # 虚拟认证器 getInfo / CTAPHID / 序号窗口 / 物理设备探测
husecctl devices           # 列出物理安全密钥
```

虚拟设备会以 `/dev/hidrawN` 出现，`fido2-token -L`、Chrome 的 WebAuthn 均可直接使用。

## 3. 配对与远程路径

远程认证端（Android）：

1. 打开 App → 启动服务；
2. 在"配对"卡片点击"生成配对码"，屏幕显示 6 位码。

本地：

```bash
# 1) 在配置中登记对端（或仅用命令行地址）
#    manual_peers[0].endpoint = quic://<B 的 IP>:8443

# 2) 配对（输入 B 屏幕上显示的 6 位码）
husecctl pair --endpoint quic://192.168.1.20:8443 --peer-id remote-phone

# 3) 切换活动后端到远程
husecctl switch remote

# 4) 验证隧道（会通过隧道读取 B 的 getInfo）
husecctl selftest
```

之后浏览器注册/断言即走远程路径；B 会显示 RP ID 并要求本地确认（需要 UV 时触发
Android 生物识别）。本地传来的"已批准"标记只作为提示，远程端始终独立验证。

撤销：

```bash
husecctl peers
husecctl revoke remote-phone     # 旧会话立即失效
```

## 4. 关键安全设计

- **本地不解析业务语义**：只读取命令码、`rp.id`、`allowList[].id` 用于路由与上下文绑定，
  payload 字节原样隧道传输。
- **证明格式**：`makeCredential` 返回 `packed` 自证明（用凭据私钥签名 authData||clientDataHash），
  浏览器与 libfido2 均可验证；`none` 仅作为签名失败时的兜底。
- **PIN**：`authenticatorClientPIN` 支持 pinUvAuthProtocol 1 与 2（广告 2，兼容旧客户端），
  含重试计数、UV 重试计数与 PIN 变更。
- **远程认证端是安全边界**：重算 `rp_id_hash`/`cred_id_hash` 与帧内声明比对，不信任本地的任何断言；
  签名前必须完成本地 UP，`uv=true` 时必须本地 UV。
- **传输**：QUIC（TLS 1.3，仅 X25519，禁用 0-RTT/会话恢复），证书即长期身份，
  SPKI SHA-256 指纹固定；应用层用 TLS exporter + 双方 nonce 经 HKDF-SHA512 派生 `session_id`，
  把帧钉死在这条通道上。
- **序号**：每方向严格 `seq+1`；重复 → `REPLAY_DETECTED`，跳号 → `SEQ_GAP`，均关闭会话并审计。
- **进程隔离**：网络侧（QUIC/TLS、配对握手、远程 CTAP 转发）由普通用户运行的
  `husec-web-bridge` 承担；root 守护进程只通过 `0660 root:input` 的本地 socket 与它交互，
  不直接解析网络数据。不新增用户或组。
- **密钥**：Linux 优先 TPM2（签名在 TPM 内）；无 TPM 时默认自动回退到平台绑定封装文件
  （机器绑定 AES-256-GCM，复制到其他机器无法解密，但不防御本机 root），并要求
  `husecctl confirm-backend` 显式确认；Android 走 Keystore/StrongBox（每次签名级生物识别）。
  私钥不落明文、不进日志。
- **审计**：只记录时间、方向、对端、会话前缀、RP ID、操作、结果，绝不含签名原文与载荷。

## 5. 配置

本机配置见 `packaging/deb/husec/etc/husec/config.yaml`，远程认证端见
`packaging/deb/husec/etc/husec/remote.yaml`。

要点：

- `software.key_store`: `file`（默认）或 `tpm`。`file` 是默认生产选项，
  无需额外开关；需要 TPM 时显式改为 `tpm`。
- `software.allow_insecure_fallback`: 默认 `true`，表示 TPM 不可用时自动回退到
  `file`；回退后状态页会提示，需运行 `husecctl confirm-backend`。
- `tunnel.bridge_socket`: 与 `husec-web-bridge` 的本地 socket，默认
  `/run/husec/web-bridge.sock`。
- `policy.allow_remote_create`: 默认 `false`，即默认禁止把凭据创建到远程设备。
- `approval.auto_approve`: 仅研发环境可用，生产应通过 `husecctl approve`。
- 远程端的 `approval.mode`: `per_request` / `per_session` / `remember`。

## 6. 本地审批（软件后端）

软件后端签名前需要本地确认：

```bash
husecctl approve list
husecctl approve allow 1              # 仅 UP
husecctl approve allow 1 --pin 123456 # 请求需要 UV 时必须提供软件 PIN
husecctl approve deny 1
```

`approve list` 会显示 `需要 UV=true/false`。**file 后端**下本地审批即视为完成 UV，
不需要 PIN；**TPM 后端**仍要求 `--pin`，未提供或错误时不会消费待审批项。
TPM 的软件 PIN 通过 `fido2-token -S /dev/hidrawN` 或浏览器 `authenticatorClientPIN` 设置。

## 7. 远程认证端（Linux 调试版）

```bash
./target/release/husec-remote --config packaging/deb/husec/etc/husec/remote.yaml \
    --state-dir /tmp/husec-remote --pair
```

控制台命令：`pair` / `code` / `close` / `mode per_request|per_session|remember` / `status` / `quit`。
审批提示直接在该终端输入 `y`/`n`；需要 UV 时输入本机软件 PIN。

## 8. Android 构建

见 `android/README.md`。概要：

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
cd android && ./gradlew assembleRelease
```

## 9. 打包

Arch：

```bash
cd packaging/arch
makepkg -si
```

Debian/Ubuntu（需要 `dpkg-deb`；Arch 需安装 `dpkg`）：

```bash
./packaging/deb/build.sh 0.1.0
sudo dpkg -i target/deb/husec_0.1.0_amd64.deb
sudo systemctl enable --now husecd
```

安装后包含 systemd 单元、udev 规则、tmpfiles 与示例配置。

## 10. 测试

```bash
cargo test -p husec-core            # 18 个单元/协议用例（帧、序号、CBOR、策略、引擎）
./tests/e2e/loopback.sh             # 配对 + 隧道 getInfo + 撤销
./tests/e2e/tunnel_ctap.sh          # 经隧道 makeCredential/getAssertion 并验签
./tests/security/scan_logs.sh /var/log/husec
```

`tests/e2e/tunnel_ctap.sh` 断言凭据只写入远程认证端、本地库为空，从而证明请求确实走了隧道
而非回退到本地软件后端。

与 libfido2 的互操作已实测：

```bash
fido2-cred -M -i cred_param -o cred.out /dev/hidrawN
fido2-cred -V -i cred.out -o cred.pem
fido2-assert -G -i assert_in -o assert.out /dev/hidrawN
fido2-assert -V -i assert.out cred.pem
fido2-token -S /dev/hidrawN        # 设置 PIN（pinUvAuthProtocol 2）
```

验收对照见 `docs/ACCEPTANCE.md`。

## 11. 与 DESIGN.md 的偏差

见 `docs/PLAN.md` §2（D-1 ~ D-8）与 `docs/PROTOCOL.md` 开头映射表，摘要：

1. 握手密码学由 QUIC/TLS 1.3 承担，应用层只派生会话绑定（`session_id`/`auth_tag`）；
2. 帧不再携带独立 AEAD tag，`aad_flags` 上下文改为 远程端交叉校验字段；
3. 传输由 `wss://` 改为 `quic://`；
4. `clientPIN` 由活动后端处理，A 不维护 PIN 状态；
5. 单一活动认证器：跨后端常驻凭据不在首版枚举；
6. Linux 虚拟认证器使用内核 `uhid` + CTAPHID，事件布局由 `uhid-virt` 安全封装，
   不手写 `uhid_event` 字节结构；
7. Android 只做远程认证端（平台不提供对外扮演认证器的 API）；
8. 网络侧从 core 守护进程拆出为普通用户运行的 `husec-web-bridge`，经 `input` 组 socket
   与 root 守护进程交互。

## 12. 目录

```text
crates/husec-core/    共享核心（含 UniFFI）
crates/husecd/        本地守护进程
crates/husecctl/      控制 CLI
crates/husec-web-bridge/ 普通用户运行的网络桥
crates/husec-remote/  远程认证端（Linux 调试版）
android/              远程认证端 Android App
packaging/            deb / Android 打包
docs/                 需求、计划、协议
tests/                e2e 与安全检查脚本
```

## 13. 许可证

Apache-2.0。
