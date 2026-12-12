//! husecctl：设备 A 控制面客户端。

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

#[derive(Parser, Debug)]
#[command(name = "husecctl", version, about = "RemoteFIDO 设备 A 控制工具")]
struct Cli {
    /// 控制面 socket
    #[arg(long, default_value = "/run/husec/control.sock", env = "HUSEC_SOCKET")]
    socket: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// 查看守护进程状态
    Status,
    /// 列出后端
    Backends,
    /// 切换活动后端
    Switch {
        #[arg(value_parser(["hardware", "software", "remote", "mock"]))]
        backend: String,
    },
    /// 策略查看/修改
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// 查看已配对设备
    Peers,
    /// 撤销配对
    Revoke { peer_id: String },
    /// 与远程认证端配对（6 位码显示在远程端上）
    Pair {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        code: Option<String>,
        #[arg(long, default_value = "remote")]
        peer_id: String,
        #[arg(long, default_value = "远程认证器")]
        label: String,
    },
    /// 处理本地待审批请求
    Approve {
        #[command(subcommand)]
        action: ApproveAction,
    },
    /// 列出 mDNS 候选（仅候选，未认证）
    Discovery,
    /// 自检
    Selftest,
    /// 查看审计日志尾部
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// 列出系统中的物理安全密钥
    Devices,
    /// 确认接受 TPM→文件后端的自动降级
    ConfirmBackend,
    /// 发送原始 JSON 请求（调试用）
    Raw { json: String },
}

#[derive(Subcommand, Debug)]
enum PolicyAction {
    Show,
    Set {
        #[arg(long)]
        allow_remote_create: Option<bool>,
        #[arg(long)]
        default_backend: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ApproveAction {
    List,
    Allow {
        id: u64,
        #[arg(long)]
        pin: Option<String>,
    },
    Deny {
        id: u64,
    },
}

#[derive(Subcommand, Debug)]
enum AuditAction {
    Tail {
        #[arg(short = 'n', long, default_value = "20")]
        lines: usize,
    },
}

fn main() {
    let cli = Cli::parse();
    let request = match build_request(&cli) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("参数错误：{e}");
            std::process::exit(2);
        }
    };
    let response = match send(&cli.socket, &request) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("无法连接 husecd（{}）：{e}", cli.socket.display());
            eprintln!("提示：确认服务已启动：systemctl status husecd");
            std::process::exit(1);
        }
    };

    if cli.cmd.raw() {
        println!("{}", serde_json::to_string_pretty(&response).unwrap());
        return;
    }
    if response.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let msg = response
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("未知错误");
        eprintln!("操作失败：{msg}");
        std::process::exit(1);
    }
    render(&cli.cmd, &response);
}

impl Cmd {
    fn raw(&self) -> bool {
        matches!(self, Cmd::Raw { .. })
    }
}

fn build_request(cli: &Cli) -> Result<Value, String> {
    Ok(match &cli.cmd {
        Cmd::Status => json!({"cmd": "status"}),
        Cmd::Backends => json!({"cmd": "backends"}),
        Cmd::Switch { backend } => json!({"cmd": "switch", "backend": backend}),
        Cmd::Policy { action } => match action {
            PolicyAction::Show => json!({"cmd": "policy"}),
            PolicyAction::Set {
                allow_remote_create,
                default_backend,
            } => {
                let mut patch = serde_json::Map::new();
                if let Some(v) = allow_remote_create {
                    patch.insert("allow_remote_create".into(), json!(v));
                }
                if let Some(v) = default_backend {
                    patch.insert("default_backend".into(), json!(v));
                }
                json!({"cmd": "policy_set", "policy": Value::Object(patch)})
            }
        },
        Cmd::Peers => json!({"cmd": "peers"}),
        Cmd::Revoke { peer_id } => json!({"cmd": "revoke", "peer_id": peer_id}),
        Cmd::Pair {
            endpoint,
            code,
            peer_id,
            label,
        } => {
            let code = match code {
                Some(c) => c.clone(),
                None => {
                    eprint!("请输入远程认证端上显示的 6 位配对码：");
                    std::io::stderr().flush().ok();
                    let mut line = String::new();
                    std::io::stdin()
                        .read_line(&mut line)
                        .map_err(|e| e.to_string())?;
                    line.trim().to_string()
                }
            };
            if husec_core::pairing::normalize_code(&code).is_none() {
                return Err("配对码必须是 6 位数字".into());
            }
            json!({"cmd": "pair", "endpoint": endpoint, "code": code, "peer_id": peer_id, "label": label})
        }
        Cmd::Approve { action } => match action {
            ApproveAction::List => json!({"cmd": "approve_list"}),
            ApproveAction::Allow { id, pin } => {
                json!({"cmd": "approve", "id": id, "allow": true, "pin": pin})
            }
            ApproveAction::Deny { id } => json!({"cmd": "approve", "id": id, "allow": false}),
        },
        Cmd::Discovery => json!({"cmd": "discovery"}),
        Cmd::Selftest => json!({"cmd": "selftest"}),
        Cmd::Audit { action } => match action {
            AuditAction::Tail { lines } => json!({"cmd": "audit_tail", "n": lines}),
        },
        Cmd::Devices => json!({"cmd": "devices"}),
        Cmd::ConfirmBackend => json!({"cmd": "confirm_backend"}),
        Cmd::Raw { json } => serde_json::from_str(json).map_err(|e| format!("JSON 非法: {e}"))?,
    })
}

fn send(path: &PathBuf, request: &Value) -> std::io::Result<Value> {
    let mut stream = UnixStream::connect(path)?;
    let mut line = serde_json::to_vec(request).unwrap_or_default();
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    serde_json::from_str(&resp)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

fn render(cmd: &Cmd, resp: &Value) {
    match cmd {
        Cmd::Status => {
            println!("RemoteFIDO 设备 A 状态");
            println!("  版本          : {}", s(resp, "version"));
            println!("  运行时长      : {} 秒", s(resp, "uptime_s"));
            println!("  活动后端      : {}", s(resp, "active_backend"));
            println!(
                "  虚拟认证器    : {}",
                if resp.get("uhid_ready").and_then(|v| v.as_bool()) == Some(true) {
                    "已就绪（hidraw）"
                } else {
                    "不可用（无 /dev/uhid 权限？）"
                }
            );
            println!("  已配对设备    : {}", s(resp, "pairings"));
            println!("  远程会话      : {}", s(resp, "remote_session"));
            println!(
                "  Web 网络桥    : {}",
                if resp
                    .get("web_bridge_connected")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    "已连接"
                } else {
                    "未连接（systemctl --user start husec-web-bridge）"
                }
            );
            println!("  本机指纹      : {}", s(resp, "identity_fp"));
            let store = s(resp, "software_key_store");
            let fallback = resp
                .get("file_backend_fallback")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            println!(
                "  软件密钥库    : {}{}",
                store,
                if fallback {
                    "（TPM 不可用，已自动降级）"
                } else {
                    ""
                }
            );
            println!(
                "  UV 方式       : {}",
                if store == "file" {
                    "本地审批（无需 PIN）"
                } else {
                    "软件 PIN"
                }
            );
            if resp
                .get("file_backend_needs_confirmation")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                println!();
                println!("  !! 已回退到文件后端，尚未确认。");
                println!("     请运行：husecctl confirm-backend");
            }
            if let Some(p) = resp.get("pending_approvals").and_then(|v| v.as_array()) {
                if !p.is_empty() {
                    println!("  待审批        : {} 条（husecctl approve list）", p.len());
                }
            }
        }
        Cmd::Backends => {
            println!("活动后端：{}", s(resp, "active"));
            if let Some(list) = resp.get("configured").and_then(|v| v.as_array()) {
                let names: Vec<String> = list
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
                println!("已配置：{}", names.join(", "));
            }
            println!(
                "允许远程创建凭据：{}",
                resp.get("allowed_remote_create")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            );
        }
        Cmd::Peers => {
            let empty = vec![];
            let peers = resp
                .get("peers")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            if peers.is_empty() {
                println!("尚无已配对设备。使用 husecctl pair --endpoint quic://<B>:8443 配对。");
                return;
            }
            println!(
                "{:<20} {:<18} {:<20} {:<12}",
                "PEER ID", "标签", "指纹(前16)", "授权"
            );
            for p in peers {
                println!(
                    "{:<20} {:<18} {:<20} {:<12}",
                    s(p, "peer_id"),
                    s(p, "label"),
                    s(p, "short_fp"),
                    s(p, "approval_default")
                );
            }
        }
        Cmd::Approve {
            action: ApproveAction::Allow { id, .. },
        } => {
            println!("已允许审批 ID={id}。");
        }
        Cmd::Approve {
            action: ApproveAction::Deny { id },
        } => {
            println!("已拒绝审批 ID={id}。");
        }
        Cmd::Approve { .. } => {
            let empty = vec![];
            let list = resp
                .get("pending")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            if list.is_empty() {
                println!("没有待审批请求。");
                return;
            }
            for p in list {
                println!(
                    "ID={}  RP={}  操作={}  需要 UV={}",
                    s(p, "id"),
                    s(p, "rp_id"),
                    s(p, "operation"),
                    p.get("uv_required")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                );
            }
            println!("\n允许：husecctl approve allow <ID> [--pin <软件PIN>]");
            println!("拒绝：husecctl approve deny <ID>");
            println!("file 后端的 UV 请求无需 --pin；TPM 后端仍需软件 PIN。");
        }
        Cmd::Discovery => {
            let empty = vec![];
            let list = resp
                .get("candidates")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            if list.is_empty() {
                println!("未发现候选设备（mDNS 仅用于发现，必须配对后才可信任）。");
                return;
            }
            println!("{:<32} {:<28} {:<6} 版本", "实例", "主机", "端口");
            for c in list {
                println!(
                    "{:<32} {:<28} {:<6} {}",
                    s(c, "instance"),
                    s(c, "host"),
                    s(c, "port"),
                    s(c, "ver")
                );
            }
        }
        Cmd::Selftest => {
            let empty = vec![];
            let checks = resp
                .get("checks")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            for c in checks {
                let ok = c.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                println!(
                    "[{}] {}{}",
                    if ok { "通过" } else { "失败" },
                    s(c, "name"),
                    c.get("count")
                        .and_then(|v| v.as_u64())
                        .map(|n| format!("（{n} 个设备）"))
                        .unwrap_or_default()
                );
                if let Some(devs) = c.get("devices").and_then(|v| v.as_array()) {
                    for d in devs {
                        println!(
                            "      {} {:04x}:{:04x} {}",
                            s(d, "path"),
                            d.get("vendor").and_then(|v| v.as_u64()).unwrap_or(0),
                            d.get("product").and_then(|v| v.as_u64()).unwrap_or(0),
                            s(d, "name")
                        );
                    }
                }
            }
        }
        Cmd::Devices => {
            let empty = vec![];
            let list = resp
                .get("devices")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            if list.is_empty() {
                println!("未发现物理安全密钥。");
                return;
            }
            println!("{:<20} {:<12} 名称", "路径", "VID:PID");
            for d in list {
                println!(
                    "{:<20} {:04x}:{:04x}  {}",
                    s(d, "path"),
                    d.get("vendor").and_then(|v| v.as_u64()).unwrap_or(0),
                    d.get("product").and_then(|v| v.as_u64()).unwrap_or(0),
                    s(d, "name")
                );
            }
        }
        Cmd::ConfirmBackend => match resp.get("note").and_then(|v| v.as_str()) {
            Some(note) => println!("{note}"),
            None => println!("已确认文件后端降级。"),
        },
        Cmd::Audit { .. } => {
            if let Some(lines) = resp.get("lines").and_then(|v| v.as_array()) {
                for l in lines {
                    if let Some(s) = l.as_str() {
                        println!("{s}");
                    }
                }
            }
        }
        _ => println!("{}", serde_json::to_string_pretty(resp).unwrap()),
    }
}

fn s(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Null) | None => "-".into(),
        Some(other) => other.to_string(),
    }
}
