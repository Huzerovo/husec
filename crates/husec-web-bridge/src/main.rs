//! `husec-web-bridge`：以普通用户身份运行的网络桥。
//!
//! 设计目标（与 ADD_NOTE 一致）：
//! - 网络侧（QUIC/TLS、配对握手、远程 CTAP 转发）不放在 root 守护进程里；
//! - 本进程只使用普通用户权限，通过 `input` 组可访问的本地 socket 与 `husecd` 交互；
//! - 信任数据（对端地址、固定指纹、超时）全部由 `husecd` 下发，本进程不落盘、不做策略决定。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use clap::Parser;
use husec_core::error::TunnelError;
use husec_core::proto::ControlMessage;
use husec_core::transport::Identity;
use husec_core::tunnel::{pair, ClientOptions, ClientSession};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser, Debug)]
#[command(
    name = "husec-web-bridge",
    version,
    about = "RemoteFIDO 网络桥（普通用户运行，经 input 组 socket 与 husecd 交互）"
)]
struct Cli {
    /// husecd 监听的本地 socket
    #[arg(long, default_value = "/run/husec/web-bridge.sock")]
    socket: PathBuf,
    /// 设备 A 的身份私钥（root 守护进程创建，0640 root:input）
    #[arg(long, default_value = "/var/lib/husec/identity.pem")]
    identity: PathBuf,
    /// 日志级别
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| cli.log_level.clone());
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(format!("husec_web_bridge={filter}"))
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let identity_path = cli.identity.clone();
    if !identity_path.exists() {
        anyhow::bail!(
            "身份文件不存在：{}。请先启动 husecd 生成身份（root 运行时权限为 0640 root:input）",
            identity_path.display()
        );
    }
    let identity = Arc::new(
        Identity::load_or_create(&identity_path)
            .map_err(|e| anyhow::anyhow!("加载身份失败: {e}"))?,
    );
    tracing::info!(
        fp = %hex::encode(identity.fingerprint().unwrap_or([0u8; 32])),
        "网络桥身份已加载"
    );

    loop {
        match UnixStream::connect(&cli.socket).await {
            Ok(stream) => {
                tracing::info!(socket = %cli.socket.display(), "已连接 husecd");
                if let Err(e) = serve(stream, identity.clone()).await {
                    tracing::warn!(error = %e, "bridge 会话结束");
                }
            }
            Err(e) => tracing::debug!(
                socket = %cli.socket.display(),
                error = %e,
                "等待 husecd 监听"
            ),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn serve(stream: UnixStream, identity: Arc<Identity>) -> anyhow::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut session: Option<ClientSession> = None;

    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(line) {
            Ok(req) => dispatch(&identity, &mut session, req).await,
            Err(e) => json!({
                "ok": false,
                "error": format!("请求不是合法 JSON: {e}"),
                "kind": "invalid",
            }),
        };
        let mut out = serde_json::to_vec(&response).unwrap_or_default();
        out.push(b'\n');
        write.write_all(&out).await?;
        write.flush().await?;
    }

    if let Some(s) = session.take() {
        s.close().await;
    }
    Ok(())
}

async fn dispatch(identity: &Identity, session: &mut Option<ClientSession>, req: Value) -> Value {
    match req.get("cmd").and_then(|v| v.as_str()).unwrap_or("") {
        "ping" => json!({"ok": true}),
        "session" => open_session(identity, session, &req).await,
        "ctap" => ctap(session, &req).await,
        "cancel" => match session.as_mut() {
            Some(s) => match s.send_control(&ControlMessage::Cancel { reason: 1 }).await {
                Ok(()) => json!({"ok": true}),
                Err(e) => err_tunnel(e),
            },
            None => json!({"ok": true, "note": "无活动会话"}),
        },
        "close" => {
            if let Some(s) = session.take() {
                s.close().await;
            }
            json!({"ok": true})
        }
        "pair" => do_pair(identity, &req).await,
        other => json!({
            "ok": false,
            "error": format!("未知命令: {other}"),
            "kind": "invalid",
        }),
    }
}

async fn open_session(identity: &Identity, slot: &mut Option<ClientSession>, req: &Value) -> Value {
    if let Some(old) = slot.take() {
        old.close().await;
    }

    let endpoint = req.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    let (_host, addr) = match husec_core::transport::parse_endpoint(endpoint) {
        Ok(v) => v,
        Err(e) => {
            return json!({"ok": false, "error": e, "kind": "invalid"});
        }
    };
    let expected_fp = req
        .get("fp")
        .and_then(|v| v.as_str())
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    let max_frame_payload = req
        .get("max_frame_payload")
        .and_then(|v| v.as_u64())
        .unwrap_or(32768) as usize;
    let idle_timeout = req
        .get("idle_timeout_s")
        .and_then(|v| v.as_u64())
        .unwrap_or(300);
    let connect_timeout = req
        .get("connect_timeout_s")
        .and_then(|v| v.as_u64())
        .unwrap_or(5);
    let peer_id = req
        .get("peer_id")
        .and_then(|v| v.as_str())
        .unwrap_or("remote")
        .to_string();

    let opts = ClientOptions {
        expected_fp,
        max_frame_payload,
        idle_timeout: Duration::from_secs(idle_timeout),
        connect_timeout: Duration::from_secs(connect_timeout),
        handshake_timeout: Duration::from_secs(5),
        caps: 0,
        peer_id,
    };
    match ClientSession::connect(identity, addr, opts).await {
        Ok(s) => {
            *slot = Some(s);
            json!({"ok": true})
        }
        Err(e) => err_tunnel(e),
    }
}

async fn ctap(slot: &mut Option<ClientSession>, req: &Value) -> Value {
    let Some(mut session) = slot.take() else {
        return json!({
            "ok": false,
            "error": "尚未建立远程会话",
            "kind": "unavailable",
        });
    };

    let payload = match decode_field(req, "payload") {
        Ok(v) => v,
        Err(e) => {
            *slot = Some(session);
            return json!({"ok": false, "error": e, "kind": "invalid"});
        }
    };
    let rp = decode_hash(req, "rp_hash");
    let cid = decode_hash(req, "cid_hash");
    let timeout = req.get("timeout_s").and_then(|v| v.as_u64()).unwrap_or(60);

    match session
        .ctap(&payload, rp, cid, Duration::from_secs(timeout))
        .await
    {
        Ok(resp) => {
            *slot = Some(session);
            json!({"ok": true, "payload": b64(&resp)})
        }
        Err(e) => {
            session.close().await;
            err_tunnel(e)
        }
    }
}

async fn do_pair(identity: &Identity, req: &Value) -> Value {
    let endpoint = req.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    let (_host, addr) = match husec_core::transport::parse_endpoint(endpoint) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": e, "kind": "invalid"}),
    };
    let code = req.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let peer_id = req
        .get("peer_id")
        .and_then(|v| v.as_str())
        .unwrap_or("remote");
    let label = req
        .get("label")
        .and_then(|v| v.as_str())
        .unwrap_or("远程认证器");
    let timeout = req.get("timeout_s").and_then(|v| v.as_u64()).unwrap_or(120);

    match pair(
        identity,
        addr,
        code,
        peer_id,
        label,
        Duration::from_secs(timeout),
    )
    .await
    {
        Ok(outcome) => json!({
            "ok": true,
            "peer_id": outcome.peer_id,
            "peer_fp": hex::encode(outcome.peer_fp),
            "label": outcome.label,
        }),
        Err(e) => err_tunnel(e),
    }
}

fn err_tunnel(e: TunnelError) -> Value {
    let kind = match e {
        TunnelError::UserDenied
        | TunnelError::UvRequired
        | TunnelError::PolicyBlocked
        | TunnelError::Cancelled => "policy",
        _ => "unavailable",
    };
    json!({
        "ok": false,
        "error": format!("{e} ({})", e.name()),
        "kind": kind,
    })
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn decode_field(req: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = req
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("缺少字段 {key}"))?;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("{key} base64 解码失败: {e}"))
}

fn decode_hash(req: &Value, key: &str) -> Option<[u8; 32]> {
    let s = req.get(key).and_then(|v| v.as_str())?;
    if s.is_empty() {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    <[u8; 32]>::try_from(raw).ok()
}
