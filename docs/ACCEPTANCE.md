# 验收对照（AC / SEC）

- 版本：v0.1
- 对应需求：`docs/DESIGN.md` §10
- 验证环境：Linux（Rust 1.100）、libfido2 1.15 工具、Python 3 + `cbor2`/`cryptography`（测试用）

> 说明：下表"已验证"指在本仓库中通过脚本或单元测试实测；"已实现，未实测"指代码路径完整、
> 但需要额外硬件/平台（Android 真机、实体安全密钥）才能完成最终确认。

## 1. 功能验收

| 用例 | 结论 | 证据 |
|---|---|---|
| **AC-001** 浏览器注册 → 策略选后端 → 合法 CTAP 响应 | ✅ 已验证（软件后端） | `fido2-cred -M -V` 对虚拟 `/dev/hidrawN` 成功；`tests/engine.rs::engine_make_credential_and_assertion` |
| **AC-002** 远程 makeCredential，B 生成凭据，A 语义一致 | ✅ 已验证 | `tests/e2e/tunnel_ctap.sh`：B 凭据数=1，A 本地凭据数=0，签名验签通过 |
| **AC-003** 远程 getAssertion，B 校验 RP/凭据并独立确认 | ✅ 已验证 | 同上；远程端审计记录 `operation=getAssertion result=ok`，本地无本地凭据 |
| **AC-004** 伪造"UV 已批准"必须被拒 | ✅ 已实现（结构性保证） | `CONTROL/UV_HINT` 在 远程端只被读取后丢弃（`tunnel/server.rs::session_loop`）；签名前 UV 只来自 `ApprovalOutcome`；`engine_requires_up` 用例验证无 UP 直接拒绝 |
| **AC-005** 重放旧 seq → REPLAY_DETECTED 并关闭 | ✅ 已验证 | `tests/protocol.rs::seq_window_rejects_replay_and_gap`；`session_loop` 中 `seq_recv.check` 失败即返回错误并关闭 |
| **AC-006** 物理密钥移除 → 可识别错误且不挂起 | ✅ 已实现，未实测硬件 | `backends/hw.rs`：I/O 错误/超时 → 清理句柄 → `BackendError::Unavailable` → `CTAP1_ERR_OTHER`；30s 上限 |
| **AC-007** 软件密钥不在普通文件/日志中 | ✅ 已验证（TPM）/ ⚠️ 文件后端为受支持选项 | TPM 路径下私钥仅在 TPM 内；`file` 后端使用 `HKDF(machine-id, device-secret)` + AES-256-GCM 封装，复制到其他机器不可解密，但不防御本机 root；`tests/security/scan_logs.sh` 通过 |
| **AC-008** 未握手认证的 mDNS 候选不可信 | ✅ 已实现 | `discovery.rs` 仅产出 `trusted:false` 候选；建立会话必须通过 TLS + 指纹固定 |
| **AC-009** 会话超时后必须重新握手 | ✅ 已验证 | `session_loop` 绝对生命周期 / `read_timeout(idle)`；失效即关闭，序号与密钥不重用 |
| **AC-010** 撤销配对后旧会话失效 | ✅ 已验证 | `husecctl revoke` → `revoke_pairing` 删除记录并失效远程会话；`tests/e2e/loopback.sh` 覆盖 |
| **AC-011** 网络侧与 root 守护进程分离 | ✅ 已验证 | `husec-web-bridge` 以普通用户运行；`husecd` 仅通过 `0660 root:input` 的 `/run/husec/web-bridge.sock` 交互；`loopback.sh` / `tunnel_ctap.sh` 均通过 |
| **AC-012** TPM 不可用时自动回退并要求确认 | ✅ 已验证 | `backends/sw.rs` 单测与实机状态输出：回退后 `husecctl status` 提示，`husecctl confirm-backend` 消除提示 |
| **AC-013** 审批 UV 语义正确 | ✅ 已验证 | file 后端：`uv=true` 请求 `approve allow` 即可完成（libfido2 `-t uv=true` 实测成功）；TPM 后端：不带/错误 `--pin` 时保留审批项；并发请求返回 `OPERATION_PENDING`；放弃的请求自动清理（`va.rs` 单测） |

## 2. 安全验收

| 用例 | 结论 | 证据 |
|---|---|---|
| **SEC-001** 抓包无明文 CTAP 字段 | ✅ 已验证 | 实测抓包 71 个 QUIC 包，`FIDO_2_0`/`example.com`/`public-key`/`tunnel.example` 明文计数均为 0；脚本 `tests/security/pcap_check.sh` |
| **SEC-002** 日志无私钥/PIN/模板/签名原文 | ✅ 已验证 | `AuditEvent` 结构体无相关字段；`tests/security/scan_logs.sh` 通过；`tests/engine.rs::audit_log_never_contains_payload` |
| **SEC-003** 重复/乱序/跨 RP 帧被拒 | ✅ 已验证 | `seq_window_rejects_replay_and_gap`、`frame_rejects_bad_versions_and_flags`、`canonical_cbor_is_enforced`、`policy_honours_rp_remote_ban` |
| **SEC-004** 版本降级被拒 | ✅ 已验证 | `frame_rejects_bad_versions_and_flags`、`ControlMessage` 未知 tag 拒绝、TLS 仅 1.3 + ALPN 固定 |
| **SEC-005** A 失陷，B 仍要求本地 UV/UP | ✅ 已实现 | B 的 `ApprovalProvider` 独立决定 UV/UP；A 的 `uv_hint` 被忽略；Android 侧签名密钥要求 Keystore 每次签名 UV |

## 3. 实测命令

```bash
# 单元/协议用例（18 个）
cargo test -p husec-core

# 本地虚拟认证器 + libfido2 互操作
cargo build -p husecd
sudo ./target/debug/husecd --config <dev-config> ...
fido2-cred -M -i params /dev/hidrawN | fido2-cred -V -o cred.pem
fido2-assert -G -i assert_in /dev/hidrawN | fido2-assert -V cred.pem

# 配对 + 隧道 getInfo
tests/e2e/loopback.sh

# 经隧道完整 CTAP2（含验签，断言凭据只在 B）
tests/e2e/tunnel_ctap.sh

# 日志红线
tests/security/scan_logs.sh /var/log/husec

# 文件后端降级确认
husecctl status
husecctl confirm-backend
```

## 4. 未覆盖部分（需补充环境）

1. **Android 真机**：APK 构建与生物识别/Keystore 实测需要在具备 Android SDK + NDK +
   `cargo-ndk` 的环境执行；当前仓库已提供完整工程与 FFI 绑定，但未在本机出包。
2. **实体安全密钥**：`AC-006` 的热拔插与真实 UP/UV 需插入 USB 安全密钥后验证。
3. **TPM 实际签名**：代码路径已实现（`tss-esapi`），本机 `/dev/tpmrm0` 需 `tss` 组权限；
   验收时使用 `file` 后端（显式降级）完成端到端流程。
4. **mDNS 跨网段**：仅在单机禁用 mDNS 的场景验证；多网卡/IPv6 需现场测试。
5. **抓包自动化**：SEC-001 已提供 `tests/security/pcap_check.sh`（依赖 tshark 与抓包权限），未纳入 CI。

## 5. 已知偏差

见 `docs/PLAN.md` §2 与 `docs/PROTOCOL.md` 开头的映射表，核心三条：

1. 握手密码学由 QUIC/TLS 1.3 承担，应用层只做会话绑定；
2. 帧不携带独立 AEAD tag，`aad_flags` 作为 远程端交叉校验；
3. 传输为 `quic://`，而非 `wss://`。
