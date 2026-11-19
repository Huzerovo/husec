//! 远程后端：把原始 CTAP 帧交给隧道客户端。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use husec_core::backend::{AuthenticatorBackend, BackendCaps, BoxFuture};
use husec_core::ctap::meta;
use husec_core::error::{BackendError, TunnelError};
use husec_core::policy::BackendKind;
use husec_core::tunnel::{ClientOptions, ClientSession};
use husec_core::transport::Identity;
use tokio::sync::Mutex;

pub struct RemoteBackend {
    identity: Arc<Identity>,
    addr: Mutex<SocketAddr>,
    peer_id: String,
    expected_fp: Mutex<Option<[u8; 32]>>,
    max_frame_payload: usize,
    connect_timeout: Duration,
    op_timeout: Duration,
    session: Mutex<Option<ClientSession>>,
    cached_info: Mutex<Option<Vec<u8>>>,
}

impl RemoteBackend {
    pub fn new(
        identity: Arc<Identity>,
        addr: SocketAddr,
        peer_id: String,
        expected_fp: Option<[u8; 32]>,
        max_frame_payload: usize,
        connect_timeout: Duration,
        op_timeout: Duration,
    ) -> Self {
        Self {
            identity,
            addr: Mutex::new(addr),
            peer_id,
            expected_fp: Mutex::new(expected_fp),
            max_frame_payload,
            connect_timeout,
            op_timeout,
            session: Mutex::new(None),
            cached_info: Mutex::new(None),
        }
    }

    /// 配对成功后更新对端地址与指纹。
    pub async fn update_peer(&self, addr: SocketAddr, fp: [u8; 32]) {
        *self.addr.lock().await = addr;
        *self.expected_fp.lock().await = Some(fp);
        self.invalidate().await;
    }

    pub async fn invalidate(&self) {
        let mut guard = self.session.lock().await;
        if let Some(s) = guard.take() {
            s.close().await;
        }
        *self.cached_info.lock().await = None;
    }

    async fn ensure_session(&self) -> Result<(), BackendError> {
        let mut guard = self.session.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        let addr = *self.addr.lock().await;
        let expected_fp = *self.expected_fp.lock().await;
        let opts = ClientOptions {
            expected_fp,
            max_frame_payload: self.max_frame_payload,
            idle_timeout: Duration::from_secs(30),
            connect_timeout: self.connect_timeout,
            handshake_timeout: Duration::from_secs(5),
            caps: 0,
            peer_id: self.peer_id.clone(),
        };
        match ClientSession::connect(&self.identity, addr, opts).await {
            Ok(s) => {
                tracing::info!(peer = %self.peer_id, "远程会话已建立");
                *guard = Some(s);
                Ok(())
            }
            Err(e) => {
                tracing::warn!(error = %e, "远程会话建立失败");
                Err(map_err(e))
            }
        }
    }

    async fn send(&self, raw: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.ensure_session().await?;
        let m = meta::parse_lossy(raw);
        let rp = m.rp_id_hash();
        let cid = m.credential_id_hash();

        let mut guard = self.session.lock().await;
        let Some(session) = guard.as_mut() else {
            return Err(BackendError::Unavailable("会话丢失".into()));
        };
        match session.ctap(raw, rp, cid, self.op_timeout).await {
            Ok(v) => {
                tracing::debug!(len = v.len(), first = v.first().copied().unwrap_or(0xFF), "隧道响应");
                Ok(v)
            }
            Err(e) => {
                drop(guard);
                self.invalidate().await;
                Err(map_err(e))
            }
        }
    }
}

fn map_err(e: TunnelError) -> BackendError {
    match e {
        TunnelError::UserDenied
        | TunnelError::UvRequired
        | TunnelError::PolicyBlocked
        | TunnelError::Cancelled => BackendError::Policy(format!("{e}")),
        other => BackendError::Unavailable(format!("{other} ({})", other.name())),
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
            if let Some(s) = self.session.lock().await.as_mut() {
                let _ = s
                    .send_control(&husec_core::proto::ControlMessage::Cancel { reason: 1 })
                    .await;
            }
            Ok(())
        })
    }
}
