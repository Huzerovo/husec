//! 本地控制面：Unix socket + 行分隔 JSON。

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::daemon::Daemon;

pub async fn serve(path: PathBuf, daemon: Arc<Daemon>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    // root 运行时把控制面 socket 交给 input 组，普通用户可直接使用 husecctl。
    crate::bridge::set_socket_permissions(&path);
    tracing::info!(socket = %path.display(), "控制面已就绪");
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let d = daemon.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(stream, d).await {
                        tracing::debug!(error = %e, "控制连接结束");
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "接受控制连接失败");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

async fn handle(stream: UnixStream, daemon: Arc<Daemon>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(line) {
            Ok(req) => dispatch(&daemon, req).await,
            Err(e) => json!({"ok": false, "error": format!("请求不是合法 JSON: {e}")}),
        };
        let mut out = serde_json::to_vec(&response).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        out.push(b'\n');
        write.write_all(&out).await?;
    }
    Ok(())
}

async fn dispatch(daemon: &Arc<Daemon>, req: Value) -> Value {
    let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    match cmd {
        "ping" => json!({"ok": true, "pong": true}),
        "status" => daemon.status(),
        "backends" => daemon.backends(),
        "switch" => {
            let b = req.get("backend").and_then(|v| v.as_str()).unwrap_or("");
            daemon.switch(b)
        }
        "policy" => daemon.policy_show(),
        "policy_set" => {
            let patch = req.get("policy").cloned().unwrap_or(Value::Null);
            daemon.policy_set(&patch)
        }
        "peers" => daemon.peers(),
        "revoke" => {
            let p = req.get("peer_id").and_then(|v| v.as_str()).unwrap_or("");
            daemon.revoke(p)
        }
        "pair" => {
            let endpoint = req.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
            let code = req.get("code").and_then(|v| v.as_str()).unwrap_or("");
            let peer_id = req
                .get("peer_id")
                .and_then(|v| v.as_str())
                .unwrap_or("remote");
            let label = req
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or("远程认证器");
            daemon.pair(endpoint, code, peer_id, label).await
        }
        "approve_list" => daemon.approve_list(),
        "approve" => {
            let id = req.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let allow = req.get("allow").and_then(|v| v.as_bool()).unwrap_or(false);
            let pin = req
                .get("pin")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            daemon.approve(id, allow, pin)
        }
        "confirm_backend" => daemon.confirm_backend(),
        "discovery" => daemon.discovery(),
        "devices" => daemon.devices(),
        "selftest" => daemon.selftest().await,
        "audit_tail" => {
            let n = req.get("n").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            daemon.audit_tail(n)
        }
        other => json!({"ok": false, "error": format!("未知命令: {other}")}),
    }
}
