//! 与用户级 `husec-web-bridge` 的本地控制通道。
//!
//! 权限模型（不新增用户/组）：
//! - root 守护进程在 `/run/husec/web-bridge.sock` 监听；
//! - socket 为 `0660 root:input`，普通用户通过既有 `input` 组连接；
//! - 信任数据（对端地址、固定指纹、超时）由守护进程下发，桥不落盘、不做策略决定。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub enum BridgeError {
    /// 用户拒绝、UV 失败、策略阻断等（不应回退到其他后端）。
    Policy(String),
    /// 桥未运行、连接断开、网络失败等。
    Unavailable(String),
    /// 桥返回了非法响应。
    Protocol(String),
}

impl BridgeError {
    pub fn message(&self) -> &str {
        match self {
            BridgeError::Policy(m) | BridgeError::Unavailable(m) | BridgeError::Protocol(m) => m,
        }
    }
}

struct Conn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

pub struct BridgeServer {
    path: PathBuf,
    conn: Mutex<Option<Conn>>,
    enabled: AtomicBool,
}

impl BridgeServer {
    /// 绑定并开始接受 bridge 连接。
    pub async fn bind(path: &Path) -> std::io::Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        set_socket_permissions(path);

        let server = Arc::new(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(None),
            enabled: AtomicBool::new(true),
        });
        let s = server.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => s.attach(stream).await,
                    Err(e) => {
                        tracing::warn!(error = %e, "web-bridge socket 接受连接失败");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });
        Ok(server)
    }

    /// socket 绑定失败时的占位实现：所有远程操作立即返回不可用。
    pub fn disabled(path: &Path) -> Arc<Self> {
        Arc::new(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(None),
            enabled: AtomicBool::new(false),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    async fn attach(&self, stream: UnixStream) {
        let (read, write) = stream.into_split();
        let mut guard = self.conn.lock().await;
        if guard.is_some() {
            tracing::warn!("已有 web-bridge 连接，使用新连接替换旧连接");
        }
        *guard = Some(Conn {
            reader: BufReader::new(read),
            writer: write,
        });
        tracing::info!("web-bridge 已连接");
    }

    /// 状态展示用：当前是否有桥连接（尽力而为，不阻塞）。
    pub fn connected_now(&self) -> bool {
        match self.conn.try_lock() {
            Ok(guard) => guard.is_some(),
            // 有请求正在进行，说明连接存在但被占用。
            Err(_) => true,
        }
    }

    /// 发送一条请求并等待响应。
    ///
    /// `wait` 用于等待桥首次连接（例如守护进程刚启动）；`timeout` 是单个请求的总时限。
    pub async fn request(
        &self,
        req: &Value,
        wait: Duration,
        timeout: Duration,
    ) -> Result<Value, BridgeError> {
        if !self.enabled.load(Ordering::SeqCst) {
            return Err(BridgeError::Unavailable(format!(
                "web-bridge socket 不可用：{}",
                self.path.display()
            )));
        }

        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if self.connected_now() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(BridgeError::Unavailable(
                    "husec-web-bridge 未连接；请运行 `systemctl --user start husec-web-bridge`"
                        .into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let mut line = serde_json::to_vec(req)
            .map_err(|e| BridgeError::Protocol(format!("请求编码失败: {e}")))?;
        line.push(b'\n');

        let mut guard = self.conn.lock().await;
        let Some(conn) = guard.as_mut() else {
            return Err(BridgeError::Unavailable("web-bridge 连接已断开".into()));
        };

        let io_result = tokio::time::timeout(timeout, async {
            conn.writer.write_all(&line).await?;
            conn.writer.flush().await?;
            let mut resp = String::new();
            let n = conn.reader.read_line(&mut resp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "web-bridge 连接已关闭",
                ));
            }
            Ok::<String, std::io::Error>(resp)
        })
        .await;

        let response = match io_result {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                *guard = None;
                return Err(BridgeError::Unavailable(format!(
                    "web-bridge 通信失败: {e}"
                )));
            }
            Err(_) => {
                *guard = None;
                return Err(BridgeError::Unavailable("web-bridge 请求超时".into()));
            }
        };
        drop(guard);

        let value: Value = serde_json::from_str(&response)
            .map_err(|e| BridgeError::Protocol(format!("web-bridge 响应非法: {e}")))?;
        if value.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(value);
        }

        let message = value
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("web-bridge 返回未知错误")
            .to_string();
        match value.get("kind").and_then(|v| v.as_str()) {
            Some("policy") => Err(BridgeError::Policy(message)),
            _ => Err(BridgeError::Unavailable(message)),
        }
    }
}

pub(crate) fn set_socket_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{chown, PermissionsExt};
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
        if unsafe { libc::geteuid() } == 0 {
            if let Some(gid) = group_gid("input") {
                let _ = chown(path, None, Some(gid));
            }
        }
    }
}

/// 读取 `/etc/group`，复用系统已有组（不新增用户/组）。
#[cfg(unix)]
pub fn group_gid(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|line| {
        let mut it = line.split(':');
        let n = it.next()?;
        it.next()?;
        let gid = it.next()?;
        if n == name {
            gid.parse().ok()
        } else {
            None
        }
    })
}

#[cfg(not(unix))]
pub fn group_gid(_name: &str) -> Option<u32> {
    None
}
