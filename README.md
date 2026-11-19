# RemoteFIDO（工作名 husec）

跨网络 FIDO2 认证软件：在 **Linux 设备 A** 上暴露标准 CTAP2 虚拟认证器，
把请求按策略路由到本地物理安全密钥、TPM 软件密钥，或经 **QUIC + TLS 1.3** 隧道
转发到 **Android 设备 B** 的远程认证器；三条路径对浏览器完全一致。

> 本软件**不声称**通过 FIDO 联盟认证。mDNS 仅用于发现候选，不作为身份依据。

设计文档：`docs/DESIGN.md`（需求）、`docs/PLAN.md`（实现计划）、`docs/PROTOCOL.md`（协议规格）。

---

## 1. 组成

| 组件 | 说明 |
|---|---|
| `husec-core` | 共享核心：隧道帧、会话绑定、CTAP2 引擎（最小集）、认证器后端抽象、SQLite、审计 |
| `husecd` | Linux 设备 A 守护进程：`/dev/uhid` 虚拟 HID + CTAPHID、策略路由、物理/TPM/远程后端、控制面 |
| `husecctl` | 设备 A 控制 CLI：状态、后端切换、配对、审批、审计、自检 |
| `husec-b` | Linux 调试版设备 B（TTY 审批），用于本机联调与自动化测试 |
| `android/` | 设备 B Android App（Kotlin + Compose + Keystore/StrongBox + 生物识别） |

数据流：

```text
浏览器 → /dev/hidrawN（虚拟 CTAP2）→ husecd
    ├─ 物理密钥：hidraw + CTAPHID 直连
    ├─ 软件密钥：TPM2 内生成/签名（无 TPM 可显式降级为平台绑定封装文件）
    └─ 远程：QUIC 隧道 → 设备 B（Keystore + 本地 UV/UP）
```

## 2. 快速开始（设备 A）

```bash
# 1) 安装依赖（Debian/Ubuntu）
sudo apt install libtss2-esys-3.0.2-0 libudev1 tpm2-tools

# 2) 编译
cargo build --release

# 3) 允许当前用户访问 /dev/uhid（开发环境）
sudo groupadd -f husec && sudo usermod -aG husec "$USER"
sudo sed -i 's/^KERNEL=="uhid".*/KERNEL=="uhid", MODE="0660", GROUP="husec"/' /etc/udev/rules.d/60-husec.rules 2>/dev/null || true
# 或直接使用仓库内规则：
sudo install -m644 packaging/deb/husec/lib/udev/rules.d/60-husec.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger

# 4) 启动（开发模式使用临时状态目录）
sudo mkdir -p /var/lib/husec /var/log/husec
sudo chown "$USER":husec /var/lib/husec /var/log/husec
sudo ./target/release/husecd --config /etc/husec/config.yaml
# 无配置时可用：
#   sudo ./target/release/husecd --config packaging/deb/husec/etc/husec/config.yaml \
#        --socket /run/husec/control.sock
```

另一个终端：

```bash
husecctl status
husecctl selftest          # 虚拟认证器 getInfo / CTAPHID / 序号窗口 / 物理设备探测
husecctl devices           # 列出物理安全密钥
```

虚拟设备会以 `/dev/hidrawN` 出现，`fido2-token -L`、Chrome 的 WebAuthn 均可直接使用。

## 3. 配对与远程路径

设备 B（Android）：

1. 打开 App → 启动服务；
2. 在"配对"卡片点击"生成配对码"，屏幕显示 6 位码。

设备 A：

```bash
# 1) 在配置中登记对端（或仅用命令行地址）
#    manual_peers[0].endpoint = quic://<B 的 IP>:8443

# 2) 配对（输入 B 屏幕上显示的 6 位码）
husecctl pair --endpoint quic://192.168.1.20:8443 --peer-id device-b-phone

# 3) 切换活动后端到远程
husecctl switch remote

# 4) 验证隧道（会通过隧道读取 B 的 getInfo）
husecctl selftest
```

之后浏览器注册/断言即走远程路径；B 会显示 RP ID 并要求本地确认（需要 UV 时触发
Android 生物识别）。设备 A 传来的"已批准"标记只作为提示，B 始终独立验证。

撤销：

```bash
husecctl peers
husecctl revoke device-b-phone     # 旧会话立即失效
```

## 4. 关键安全设计

- **设备 A 不解析业务语义**：只读取命令码、`rp.id`、`allowList[].id` 用于路由与上下文绑定，
  payload 字节原样隧道传输。
- **证明格式**：`makeCredential` 返回 `packed` 自证明（用凭据私钥签名 authData||clientDataHash），
  浏览器与 libfido2 均可验证；`none` 仅作为签名失败时的兜底。
- **PIN**：`authenticatorClientPIN` 支持 pinUvAuthProtocol 1 与 2（广告 2，兼容旧客户端），
  含重试计数、UV 重试计数与 PIN 变更。
- **设备 B 是安全边界**：重算 `rp_id_hash`/`cred_id_hash` 与帧内声明比对，不信任 A 的任何断言；
  签名前必须完成本地 UP，`uv=true` 时必须本地 UV。
- **传输**：QUIC（TLS 1.3，仅 X25519，禁用 0-RTT/会话恢复），证书即长期身份，
  SPKI SHA-256 指纹固定；应用层用 TLS exporter + 双方 nonce 经 HKDF-SHA512 派生 `session_id`，
  把帧钉死在这条通道上。
- **序号**：每方向严格 `seq+1`；重复 → `REPLAY_DETECTED`，跳号 → `SEQ_GAP`，均关闭会话并审计。
- **密钥**：Linux 走 TPM2（签名在 TPM 内）；Android 走 Keystore/StrongBox（每次签名级生物识别）。
  私钥不落明文、不进日志。
- **审计**：只记录时间、方向、对端、会话前缀、RP ID、操作、结果，绝不含签名原文与载荷。

## 5. 配置

设备 A 示例见 `packaging/deb/husec/etc/husec/config.yaml`，设备 B 见
`packaging/deb/husec/etc/husec-b/config.yaml`。

要点：

- `device_a.software.key_store`: `tpm`（默认）或 `file`；后者需 `allow_insecure_fallback: true`。
- `device_a.policy.allow_remote_create`: 默认 `false`，即默认禁止把凭据创建到远程设备。
- `device_a.approval.auto_approve`: 仅研发环境可用，生产应通过 `husecctl approve`。
- `device_b.approval.mode`: `per_request` / `per_session` / `remember`。

## 6. 本地审批（软件后端）

软件后端签名前需要设备 A 本地确认：

```bash
husecctl approve list
husecctl approve allow 1              # UP
husecctl approve allow 1 --pin 123456 # 需要 UV 时提供软件 PIN
husecctl approve deny 1
```

软件 PIN 通过浏览器 `authenticatorClientPIN`（pinUvAuthProtocol 2）设置。

## 7. 设备 B（Linux 调试版）

```bash
./target/release/husec-b --config packaging/deb/husec/etc/husec-b/config.yaml \
    --state-dir /tmp/husec-b --pair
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

```bash
# 需要 dpkg-deb（Debian/Ubuntu 自带；Arch 需安装 dpkg）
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

`tests/e2e/tunnel_ctap.sh` 断言凭据只写入设备 B、A 本地库为空，从而证明请求确实走了隧道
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
2. 帧不再携带独立 AEAD tag，`aad_flags` 上下文改为 B 侧交叉校验字段；
3. 传输由 `wss://` 改为 `quic://`；
4. `clientPIN` 由活动后端处理，A 不维护 PIN 状态；
5. 单一活动认证器：跨后端常驻凭据不在首版枚举；
6. Linux 虚拟认证器使用 `uhid` + CTAPHID（唯一不改造浏览器即可满足 INV-1 的方式）；
7. Android 只做设备 B（平台不提供对外扮演认证器的 API）。

## 12. 目录

```text
crates/husec-core/    共享核心（含 UniFFI）
crates/husecd/        设备 A 守护进程
crates/husecctl/      控制 CLI
crates/husec-b/       设备 B（Linux 调试版）
android/              设备 B Android App
packaging/            deb / Android 打包
docs/                 需求、计划、协议
tests/                e2e 与安全检查脚本
```

## 13. 许可证

Apache-2.0。
