# RemoteFIDO（husec）用户手册

- 适用版本：0.1.x
- 适用平台：本地：Linux；远程认证端：Android，或 Linux 调试版 `husec-remote`
- 相关文档：[README](../README.md)、[设计与需求](DESIGN.md)、[协议规格](PROTOCOL.md)、[验收对照](ACCEPTANCE.md)

> RemoteFIDO 不声称通过 FIDO 联盟认证。mDNS 只用于发现候选设备，不能作为身份或信任依据。

---

## 1. 系统组成

RemoteFIDO 在 Linux 本地 上暴露一个标准 CTAP2 虚拟认证器，浏览器和 `libfido2` 无需改造即可使用。认证请求可以按策略路由到：

1. 本地物理安全密钥
2. 本地 TPM 软件密钥
3. 经 QUIC + TLS 1.3 隧道转发到远程认证端 的远程认证器

典型数据流：

```text
浏览器 / libfido2
        │  /dev/hidrawN（虚拟 CTAPHID）
        ▼
     husecd（本地，可 root 运行）
        ├── 物理安全密钥
        ├── TPM 软件密钥（不可用时自动回退到封装文件）
        └── 本地 socket ──► husec-web-bridge（普通用户）
                              └── QUIC 隧道 ──► 远程认证端（Android / husec-remote）
```

本地 上安装的组件：

| 组件 | 作用 |
|---|---|
| `husecd` | 本地 守护进程，创建虚拟认证器并处理策略、审批、审计 |
| `husec-web-bridge` | 普通用户运行的网络桥，负责 QUIC/TLS、配对和远程 CTAP 转发 |
| `husecctl` | 本地 控制 CLI |
| `husec-remote` | Linux 调试版远程认证端，用于联调、测试和演示 |
| `/etc/husec/config.yaml` | 本地 配置 |
| `/etc/husec/remote.yaml` | Linux 调试版远程认证端 配置 |

---

## 2. 安装

### 2.1 Arch Linux

在 `packaging/arch` 目录执行：

```bash
cd packaging/arch
makepkg -si
```

安装包会提供：

- `/usr/bin/husecd`
- `/usr/bin/husecctl`
- `/usr/bin/husec-web-bridge`
- `/usr/bin/husec-remote`
- `/etc/husec/config.yaml`
- `/etc/husec/remote.yaml`
- systemd 系统服务：`husecd.service`、`husec-remote.service`
- systemd 用户服务：`husec-web-bridge.service`
- udev 规则
- sysusers 和 tmpfiles 配置

安装不会自动启动服务。启用顺序：

```bash
sudo systemctl enable --now husecd
systemctl --user enable --now husec-web-bridge
```

### 2.2 Debian / Ubuntu

需要 `dpkg-deb`、Rust 工具链和 TPM2 开发库：

```bash
sudo apt install build-essential pkg-config libtss2-dev dpkg
./packaging/deb/build.sh 0.1.0
sudo dpkg -i target/deb/husec_0.1.0_amd64.deb
```

### 2.3 从源码构建

```bash
cargo build --release
sudo install -Dm755 target/release/husecd /usr/bin/husecd
sudo install -Dm755 target/release/husecctl /usr/bin/husecctl
sudo install -Dm755 target/release/husec-remote /usr/bin/husec-remote
```

源码构建不会自动创建用户、目录、systemd 服务和 udev 规则；生产部署建议使用发行版包。

### 2.4 Android 远程认证端

Android 端的构建和安装见 [android/README.md](../android/README.md)。概要：

```bash
cd android
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

---

## 3. 本地 初始配置

### 3.1 编辑配置

```bash
sudoedit /etc/husec/config.yaml
```

配置采用严格模式：未知字段、版本不匹配、非法后端名都会导致启动失败，不会静默忽略。

最小配置示例：

```yaml
version: 1
virtual_authenticator:
  enabled: true
  uhid_path: "/dev/uhid"
active_backend: "software"
policy:
  default_backend: "software"
  fallback_order: ["remote", "software", "hardware"]
  allow_remote_create: false
software:
  key_store: "file"
  allow_insecure_fallback: true
approval:
  auto_approve: false
  auto_approve_uv: false
storage:
  state_dir: "/var/lib/husec"
  audit_dir: "/var/log/husec"
```

校验配置：

```bash
husecd --config /etc/husec/config.yaml --check-config
```

输出“配置合法”后即可启动。

### 3.2 关键配置项

| 配置项 | 说明 |
|---|---|
| `active_backend` | 启动时的活动后端：`hardware`、`software`、`remote`、`mock` |
| `policy.default_backend` | 策略默认后端 |
| `policy.fallback_order` | 后端回退顺序 |
| `policy.allow_remote_create` | 是否允许把新凭据创建到远程设备，默认 `false` |
| `policy.rp_rules` | 按 RP ID 覆盖 `allow_remote`、`require_uv`、`force_backend` |
| `manual_peers` | 远程认证端 的地址和可选固定指纹 |
| `tunnel.*` | 隧道帧上限、空闲超时、会话时长、审批超时、连接超时 |
| `tunnel.bridge_socket` | 与 `husec-web-bridge` 的本地 socket，默认 `/run/husec/web-bridge.sock` |
| `software.key_store` | `file`（默认）或 `tpm`；两者都是受支持的生产选项 |
| `software.allow_insecure_fallback` | TPM 不可用时是否自动回退到 `file`，默认 `true` |
| `approval.auto_approve` | 跳过本地审批，仅限研发环境 |
| `storage.state_dir` | 状态、证书、数据库目录 |
| `storage.audit_dir` | 审计日志目录 |

> **远程后端当前只使用 `manual_peers` 的第一个条目**。需要远程认证时，先配置对端并启动 `husecd`，再执行配对或切换后端。

### 3.3 默认文件后端与 TPM 选择

默认使用 `file` 后端，适用于没有 TPM、也没有物理密钥的设备：

```yaml
software:
  key_store: "file"
  allow_insecure_fallback: true
```

需要 TPM2 时改为：

```yaml
software:
  key_store: "tpm"
  allow_insecure_fallback: true
```

安全边界（必须理解）：

- 私钥以 `HKDF(machine-id, 随机 device-secret)` 派生的 AES-256-GCM 密钥封装；
- 密钥目录复制到**另一台机器**后无法解密；
- 但**不防御本机 root**，也无法防御同时拿到 `device-secret` 与 `machine-id` 的攻击者；
- 启动时会打印警告，这是预期行为。

`allow_insecure_fallback` 只在 `key_store: "tpm"` 时生效：TPM 不可用时自动回退到
`file`，状态页会显示“已自动降级”，并要求确认：

```bash
husecctl status
husecctl confirm-backend
```

确认后不再重复提示；若要把“降级”改为“直接拒绝启动”，设置
`allow_insecure_fallback: false`。

---

## 4. 权限与虚拟设备

### 4.1 加载 uhid（标准 Linux 方式）

虚拟设备通过内核 `uhid` 注册，应用层会把它当作真实 FIDO 安全密钥
（表现为 `/dev/hidrawN`）。不需要自定义内核模块，也不需要新增用户或组。

```bash
sudo modprobe uhid
ls -l /dev/uhid
```

开机自动加载：

```bash
echo uhid | sudo tee /etc/modules-load.d/uhid.conf
```

### 4.2 使用系统已有的 `input` 组

按 `docs/ADD_NOTE.md` 的最小权限方案：

1. 确保 `uhid` 模块已加载；
2. **以非 root 运行 `husecd` 时**，把运行用户加入 `input` 组；
3. 添加 udev 规则：`KERNEL=="uhid", GROUP="input", MODE="0660"`。

```bash
sudo usermod -aG input "$USER"      # 仅非 root 运行守护进程时需要
sudo tee /etc/udev/rules.d/99-uhid.rules >/dev/null <<'EOF'
KERNEL=="uhid", MODE="0660", GROUP="input"
EOF
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=misc
```

检查：

```bash
ls -l /dev/uhid
```

应类似：

```text
crw-rw---- root input ... /dev/uhid
```

安装包提供的 `husecd.service` 默认以 **root** 运行，因此无需把任何用户加入 `input`；
root 只用于访问 `/dev/uhid` 与 TPM，网络侧已拆到普通用户运行的 `husec-web-bridge`。

> 注意：`input` 组通常还能读取 `/dev/input/event*`。如果选择非 root 运行守护进程，
> 这是该权限模型的固有代价。

### 4.3 虚拟 hidraw 与浏览器访问

FIDO 设备不会产生 evdev 节点，`libinput`/`evtest` 看不到它；正确验证方式是
`/dev/hidrawN` 与 `fido2-token -L`。

安装包附带标准 logind ACL 规则，让当前登录会话可访问虚拟设备（不建组、不改归属）：

```udev
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0002", TAG+="uaccess"
```

### 4.4 身份文件与网络桥 socket

root 守护进程启动时会把身份私钥设为 `0640 root:input`，供普通用户的
`husec-web-bridge` 读取；同时监听 `/run/husec/web-bridge.sock`（`0660 root:input`）。

```bash
ls -l /var/lib/husec/identity.pem /run/husec/web-bridge.sock /run/husec/control.sock
```

`control.sock` 同样是 `0660 root:input`，因此 `input` 组用户可直接运行 `husecctl`。

> 这意味 `input` 组成员可以读取本地 的 TLS 身份私钥。该设计用于满足
> “不新增用户/组、网络桥以普通用户运行”的要求；如果这一风险不可接受，
> 应改为让网络桥以 root 运行或引入独立凭证机制。

### 4.5 TPM 权限

root 守护进程可直接访问 TPM 设备；仅当改为非 root 运行时才需要 `tss` 组：

```bash
ls -l /dev/tpmrm0 /dev/tpm0
systemctl cat husecd | grep -E 'User=|Group=|SupplementaryGroups='
```

TPM 不可用时按第 3.3 节的自动回退逻辑处理。

---

## 5. 启动与基本检查

```bash
# 守护进程（root，负责 /dev/uhid、策略、审批、审计）
sudo systemctl enable --now husecd
systemctl status husecd

# 网络桥（普通用户，负责 QUIC/TLS、配对、远程 CTAP）
systemctl --user enable --now husec-web-bridge
systemctl --user status husec-web-bridge
```

查看日志：

```bash
journalctl -u husecd -f
journalctl --user -u husec-web-bridge -f
```

> 远程后端只依赖网络桥：桥未连接时，远程请求会快速返回“不可用”，
> 并在 `husecctl status` 中显示“Web 网络桥：未连接”。

检查状态：

```bash
husecctl status
```

重点看：

- `虚拟认证器：已就绪`：`/dev/uhid` 已成功创建（启动日志应含 `UHID_START`）
- `活动后端`：当前路由目标
- `已配对设备`
- `远程会话`
- `Web 网络桥`：普通用户网络桥是否已连接
- `软件密钥库`：实际生效的 `tpm`/`file`，以及是否发生了自动降级
- `本机指纹`

查看虚拟设备：

```bash
fido2-token -L
```

浏览器访问 WebAuthn 测试站点时，应能看到新的认证器。

自检：

```bash
husecctl selftest
```

自检会检查 `getInfo`、CTAPHID 编码、序号窗口和物理设备探测，但不会替代真实浏览器或硬件测试。

---

## 6. 后端管理

查看后端：

```bash
husecctl backends
```

切换活动后端：

```bash
husecctl switch software
husecctl switch remote
husecctl switch hardware
```

注意：

- 切换只影响后续请求。
- 跨后端常驻凭据不会自动枚举。已有凭据的 `allowList` 如果指向非活动后端，可能得到“无凭据”结果。
- 生产环境不要在认证操作进行中切换后端。

查看和修改运行时策略：

```bash
husecctl policy show
husecctl policy set --allow-remote-create true
husecctl policy set --default-backend remote
```

`policy set` 修改的是当前进程的运行时策略，**不会写回 YAML**。如需重启后保留，请同时修改 `/etc/husec/config.yaml`。

---

## 7. 本地软件后端与审批

默认配置下，软件后端的签名操作需要本地 本地审批：

```bash
husecctl approve list
```

列表中的 `需要 UV=false` 表示只需用户确认；`需要 UV=true` 表示请求要求用户验证
（例如 token2.com 等测试站点）。

**file 后端**（`software.key_store: "file"`）没有独立 UV 载体：本地审批
（`allow`）即视为完成 UV，不需要 PIN。

```bash
husecctl approve allow <ID>          # 所有请求，包括 UV=true
```

**TPM 后端**仍使用软件 PIN 作为 UV：

```bash
husecctl approve allow <ID> --pin 123456
```

`husecctl status` 的 `UV 方式` 会显示当前模式：`本地审批（无需 PIN）` 或 `软件 PIN`。

拒绝：

```bash
husecctl approve deny <ID>
```

行为说明：

- 对 `需要 UV=true` 的请求，`allow` 不带 `--pin` 会被拒绝并保留审批项，不会把浏览器
  的请求消费掉；
- PIN 错误时同样保留审批项，可重试；
- 成功后会输出 `已允许审批 ID=<ID>`；
- 同一认证器一次只允许一个进行中的操作，重复请求会得到
  `CTAP2_ERR_OPERATION_PENDING`，不会顶掉当前待审批项；
- 浏览器/任务放弃请求后，待审批项会自动清理，不会让后续请求一直“忙”。

使用 TPM 后端时，软件 PIN 通过 `libfido2` 或浏览器设置：

```bash
fido2-token -S /dev/hidrawN
```

> file 后端不需要设置 PIN。手动设置的 PIN 仍然有效，但浏览器可能会要求输入它；
> 如果不希望出现 PIN 弹窗，保持 file 后端不设置 PIN 即可。

仅限研发/自动化环境可临时启用：

```yaml
approval:
  auto_approve: true
  auto_approve_uv: true
```

生产环境应保持 `auto_approve: false`。

---

## 8. 配对远程认证端

### 8.1 启动网络桥与远程认证端

本地 侧先启动网络桥（普通用户）：

```bash
systemctl --user start husec-web-bridge.service
```

用 `husecctl status` 确认“Web 网络桥：已连接”。

然后启动远程认证端：

Android：

1. 打开 App；
2. 启动远程认证服务；
3. 按界面提示生成 6 位配对码。

Linux 调试版：

```bash
husec-remote --config /etc/husec/remote.yaml \
    --state-dir /var/lib/husec-remote --pair
```

控制台命令：

```text
pair                         打开 120 秒配对窗口
code                         显示当前配对码
close                        关闭配对窗口
mode per_request|per_session|remember
status                       查看审批模式、配对窗口、PIN、凭据数
quit                         退出
```

使用 systemd 启动时，`husec-remote.service` 将标准输入绑定到 `/dev/tty1`；交互提示通常输出到 journal。首次联调建议直接在前台终端运行 `husec-remote`，以便完成配对和审批。

### 8.2 在本地 上配对

```bash
husecctl pair \
  --endpoint quic://192.168.1.20:8443 \
  --peer-id remote \
  --label "远程认证端"
```

未提供 `--code` 时会交互式要求输入 6 位码。

查看配对结果：

```bash
husecctl peers
```

核对面端指纹和标签。mDNS 发现的候选设备仍然必须经过配对和证书指纹固定，不能直接信任。

### 8.3 切换到远程后端

```bash
husecctl switch remote
husecctl selftest
```

远程 `getInfo` 成功说明隧道和配对基本可用。

如果要在远程设备上**创建新凭据**，必须显式允许：

```bash
husecctl policy set --allow-remote-create true
```

或在配置中设置：

```yaml
policy:
  allow_remote_create: true
```

默认禁止远程创建凭据，这是有意的安全默认值。

### 8.4 撤销配对

```bash
husecctl revoke remote
```

撤销后，旧远程会话应立即失效；后续连接需要重新配对。

### 8.5 mDNS 发现

```bash
husecctl discovery
```

输出仅为候选，不代表可信设备。实际连接必须通过 TLS 证书指纹固定和配对校验。

---

## 9. 审计与日志

查看最近审计记录：

```bash
husecctl audit tail
husecctl audit tail -n 100
```

审计目录：

```text
/var/log/husec
/var/log/husec-remote
```

审计记录包含时间、方向、对端、会话前缀、RP ID、操作、结果和错误码；不包含私钥、PIN、签名原文或完整载荷。

扫描日志中的敏感信息：

```bash
sudo tests/security/scan_logs.sh /var/log/husec
```

注意：扫描目录不存在时脚本现在会返回失败，而不是误报通过。

---

## 10. 服务管理与升级

```bash
sudo systemctl stop husecd
sudo systemctl restart husecd
sudo systemctl disable husecd
journalctl -u husecd -b --no-pager
```

Arch 升级：

```bash
cd packaging/arch
makepkg -si
```

Debian 升级：

```bash
sudo dpkg -i husec_<新版本>_<架构>.deb
```

配置文件属于备份文件，包管理器升级时会保留本地修改；升级后仍建议执行：

```bash
husecd --config /etc/husec/config.yaml --check-config
```

---

## 11. 卸载

Arch：

```bash
sudo systemctl disable --now husecd
sudo pacman -R husec
```

Debian：

```bash
sudo systemctl disable --now husecd
sudo dpkg -r husec
```

运行数据默认保留：

```text
/var/lib/husec
/var/lib/husec-remote
/var/log/husec
/var/log/husec-remote
```

确认不再需要后可手动删除：

```bash
sudo rm -rf /var/lib/husec /var/lib/husec-remote
sudo rm -rf /var/log/husec /var/log/husec-remote
```

---

## 12. 常见问题

### 12.1 `husecctl status` 显示虚拟认证器不可用

依次检查：

```bash
ls -l /dev/uhid
lsmod | grep uhid
stat -c '%A %U %G %n' /dev/uhid
journalctl -u husecd -b --no-pager | grep -E 'UHID_START|无法创建'
```

常见原因：

- `/dev/uhid` 不存在：内核未提供 `uhid` 或模块未加载（`modprobe uhid`）；
- 设备节点不是 `0660 root:input`：udev 规则未生效；
- `husecd` 以非 root 运行但用户不在 `input` 组；
- systemd unit 的 `DeviceAllow` 配置不正确。

若使用安装包（root 运行），权限通常不是问题，优先看 `UHID_START` 与内核日志。

### 12.2 `husecctl` 无法连接控制面

```bash
ls -l /run/husec/control.sock
systemctl status husecd
```

确认服务已启动，或显式指定 socket：

```bash
husecctl --socket /run/husec/control.sock status
```

### 12.3 远程连接失败

检查：

- `husecctl status` 中“Web 网络桥”是否为“已连接”；
- `systemctl --user status husec-web-bridge` 和 `journalctl --user -u husec-web-bridge`；
- 网络桥是否能读取 `/var/lib/husec/identity.pem`（应为 `0640 root:input`，
  且当前用户在 `input` 组）；
- `/run/husec/web-bridge.sock` 是否为 `0660 root:input`；
- B 是否监听 UDP 8443；
- 防火墙是否放行 UDP 8443；
- A 的 `manual_peers[0].endpoint` 是否为 `quic://...`；
- 是否已完成配对；
- B 的证书/身份文件是否可读；
- 两端时间是否明显偏离（证书有效期校验）；
- `journalctl -u husecd` 和 B 端日志。

### 12.4 远程注册被拒绝

默认策略禁止在远程设备创建凭据。检查：

```bash
husecctl policy show
```

需要时显式设置 `allow_remote_create: true`，并确认对应 RP 规则没有禁止远程。

### 12.5 UV 或 PIN 失败

- 先看 `husecctl status` 的 `UV 方式`：
  - `本地审批（无需 PIN）`：file 后端，`husecctl approve allow <ID>` 即可；
  - `软件 PIN`：TPM 后端，必须 `--pin <PIN>`；
- TPM 模式下不带 `--pin` 或 PIN 错误，审批项会被保留，不会消费请求；
- TPM 模式尚未设置 PIN 时，执行 `fido2-token -S /dev/hidrawN`；
- 浏览器仍无反应时，确认当前只有一个待审批 ID，且未被新请求顶掉；
- B 的 UV 由 B 本地审批或 Android 生物识别完成；
- PIN 重试次数耗尽后需要按认证器语义重置 PIN。

> 注意：`approve allow` 成功后会输出 `已允许审批 ID=<ID>`。
> 旧版本在成功后会误打印“没有待审批请求”，那是处理后的队列快照，不是失败。

### 12.6 TPM 初始化失败

```bash
ls -l /dev/tpmrm0 /dev/tpm0
id husec
systemctl cat husecd
```

确认 `tss` 组和 TPM 设备权限。默认已是 `key_store: "file"`；只有显式改为
`key_store: "tpm"` 时才会访问 TPM。

### 12.7 B 端审批没有出现

Linux 调试版使用终端交互，`husec-remote.service` 的提示位于 `/dev/tty1`。首次联调建议直接在前台终端运行 `husec-remote`。

Android 端请确认：

- 前台服务正在运行；
- 通知权限已授予；
- 审批请求页面正在轮询；
- 生物识别可用。

### 12.8 网络桥未连接 / 权限错误

```bash
ls -l /run/husec/web-bridge.sock /var/lib/husec/identity.pem
systemctl --user status husec-web-bridge
journalctl --user -u husec-web-bridge -b --no-pager
id
```

- socket 或身份文件不是 `root:input 0660/0640`：确认 `husecd` 以 root 启动，
  且系统存在 `input` 组（本项目不新建用户/组）；
- 当前用户不在 `input` 组：普通用户桥无法连接（这是预期的权限模型）；
- 身份文件不存在：先启动 `husecd`，它会生成身份并设置权限。

### 12.9 升级后配置无法加载

配置使用严格校验。常见原因是新增/拼错字段、`version` 不匹配、`endpoint` 不是 `quic://`，或指纹格式错误。执行：

```bash
husecd --config /etc/husec/config.yaml --check-config
```

---

## 13. 安全使用建议

- 保持 `approval.auto_approve: false`。
- 优先使用 TPM；`file` 后端是受支持的降级选项，但要知道它不防御本机 root。
- 发生自动降级后，及时运行 `husecctl confirm-backend` 并评估是否需要修复 TPM。
- `husecd` 以 root 运行时只承担本地设备、策略和审计；不要让它重新承担网络解析。
- 网络桥必须保持普通用户运行；`input` 组与 socket 权限是当前权限模型的一部分。
- 身份私钥为 `0640 root:input`，意味着 `input` 组成员可读取；若不可接受，
  应重新评估该权限模型。
- 远程创建凭据保持默认关闭，确需开启时按 RP 限制。
- 配对后核对指纹；mDNS 只用于发现。
- 定期检查审计日志和失败记录。
- 不要在日志、脚本参数或聊天记录中传递 PIN 和私钥。

---

## 14. 已知限制

- Android 只能作为远程认证端，不能作为本地。
- 首版主要支持 ES256；RS256 等算法可能返回不支持。
- NAT 穿透不在范围内，本地 需要能直连远程认证端 的 UDP 端口。
- 跨后端常驻凭据不会自动枚举。
- 实体安全密钥热拔插、真实 TPM 签名、Android 真机生物识别和 mDNS 跨网段仍需在对应环境完成最终验收。
- `husec-remote` 是 Linux 调试实现，不是生产级远程认证端。
- root 守护进程 + 用户级网络桥的权限模型要求 `input` 组可信；该组也能读取
  `/dev/input/event*` 和身份私钥。
- 网络桥通过本地 socket 向 root 守护进程转发 CTAP 响应，因此 `input` 组成员
  理论上可以影响远程响应的内容；这与“该组可操作虚拟设备”的既有信任边界一致。
