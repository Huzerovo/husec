//! 远程后端：经本地 socket 委托给普通用户运行的 `husec-web-bridge`。
//!
//! 守护进程本身不做 QUIC/TLS 与网络解析；bridge 也不持有策略或信任数据。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use husec_core::backend::{AuthenticatorBackend, BackendCaps, BoxFuture};
use husec_core::ctap::meta;
use husec_core::error::BackendError;
use husec_core::policy::BackendKind;
use serde_json::json;
use tokio::sync::Mutex;

use crate::bridge::{BridgeError, BridgeServer};

pub struct RemoteBackend {
    bridge: Arc<BridgeServer>,
    endpoint: Mutex<String>,
    peer_id: String,
    expected_fp: Mutex<Option<[u8; 32]>>,
    max_frame_payload: usize,
    connect_timeout: Duration,
    op_timeout: Duration,
    session_active: AtomicBool,
    cached_info: Mutex<Option<Vec<u8>>>,
}

impl RemoteBackend {
    pub fn new(
        bridge: Arc<BridgeServer>,
        endpoint: String,
        peer_id: String,
        expected_fp: Option<[u8; 32]>,
        max_frame_payload: usize,
        connect_timeout: Duration,
        op_timeout: Duration,
    ) -> Self {
        Self {
            bridge,
            endpoint: Mutex::new(endpoint),
            peer_id,
            expected_fp: Mutex::new(expected_fp),
            max_frame_payload,
            connect_timeout,
            op_timeout,
            session_active: AtomicBool::new(false),
            cached_info: Mutex::new(None),
        }
    }

    /// 配对成功后更新对端地址与指纹。
    pub async fn update_peer(&self, endpoint: String, fp: [u8; 32]) {
        *self.endpoint.lock().await = endpoint;
        *self.expected_fp.lock().await = Some(fp);
        self.invalidate().await;
    }

    pub async fn invalidate(&self) {
        self.session_active.store(false, Ordering::SeqCst);
        *self.cached_info.lock().await = None;
        let _ = self
            .bridge
            .request(
                &json!({"cmd": "close"}),
                Duration::from_millis(0),
                Duration::from_secs(1),
            )
            .await;
    }

    async fn ensure_session(&self) -> Result<(), BackendError> {
        if self.session_active.load(Ordering::SeqCst) {
            return Ok(());
        }
        let endpoint = self.endpoint.lock().await.clone();
        let fp = *self.expected_fp.lock().await;
        let req = json!({
            "cmd": "session",
            "endpoint": endpoint,
            "peer_id": self.peer_id,
            "fp": fp.map(hex::encode),
            "max_frame_payload": self.max_frame_payload,
            "idle_timeout_s": 300,
            "connect_timeout_s": self.connect_timeout.as_secs().max(1),
        });
        match self
            .bridge
            .request(
                &req,
                self.connect_timeout,
                self.connect_timeout.max(Duration::from_secs(1)),
            )
            .await
        {
            Ok(_) => {
                self.session_active.store(true, Ordering::SeqCst);
                tracing::info!(peer = %self.peer_id, "远程会话已通过 web-bridge 建立");
                Ok(())
            }
            Err(e) => {
                tracing::warn!(error = %e.message(), "web-bridge 建立会话失败");
                Err(map_bridge(e))
            }
        }
    }

    async fn send(&self, raw: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.ensure_session().await?;
        let m = meta::parse_lossy(raw);
        let b64 = |h: Option<[u8; 32]>| {
            h.map(|v| base64::engine::general_purpose::STANDARD.encode(v))
                .unwrap_or_default()
        };
        let req = json!({
            "cmd": "ctap",
            "payload": base64::engine::general_purpose::STANDARD.encode(raw),
            "rp_hash": b64(m.rp_id_hash()),
            "cid_hash": b64(m.credential_id_hash()),
            "timeout_s": self.op_timeout.as_secs().max(1),
        });
        match self
            .bridge
            .request(&req, Duration::from_millis(0), self.op_timeout)
            .await
        {
            Ok(v) => {
                let payload = v.get("payload").and_then(|x| x.as_str()).ok_or_else(|| {
                    BackendError::Unavailable("web-bridge 响应缺少 payload".into())
                })?;
                base64::engine::general_purpose::STANDARD
                    .decode(payload)
                    .map_err(|e| BackendError::Unavailable(format!("响应解码失败: {e}")))
            }
            Err(e) => {
                self.session_active.store(false, Ordering::SeqCst);
                Err(map_bridge(e))
            }
        }
    }
}

fn map_bridge(e: BridgeError) -> BackendError {
    match e {
        BridgeError::Policy(m) => BackendError::Policy(m),
        BridgeError::Unavailable(m) => BackendError::Unavailable(m),
        BridgeError::Protocol(m) => BackendError::Unavailable(format!("协议错误: {m}")),
    }
}

impl AuthenticatorBackend for RemoteBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Remote
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            rk: true,
            uv: true,
            pin: true,
            transports: vec!["hybrid".into()],
        }
    }

    fn get_info(&self) -> BoxFuture<'_, Result<Vec<u8>, BackendError>> {
        Box::pin(async move {
            if let Some(v) = self.cached_info.lock().await.as_ref() {
                return Ok(v.clone());
            }
            let info = self.send(&[0x04]).await?;
            *self.cached_info.lock().await = Some(info.clone());
            Ok(info)
        })
    }

    fn handle_raw<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.send(raw).await })
    }

    fn make_credential<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.send(raw).await })
    }

    fn get_assertion<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.send(raw).await })
    }

    fn cancel(&self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let _ = self
                .bridge
                .request(
                    &json!({"cmd": "cancel"}),
                    Duration::from_millis(0),
                    Duration::from_secs(2),
                )
                .await;
            Ok(())
        })
    }
}

/// 供控制面显示的辅助：把 socket 地址转成规范 endpoint 字符串。
pub fn endpoint_string(addr: SocketAddr) -> String {
    format!("quic://{addr}")
}
