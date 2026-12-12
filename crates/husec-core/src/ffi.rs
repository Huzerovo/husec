//! UniFFI 接口：供 Android（Kotlin）调用。
//!
//! 设计要点：
//! - 隧道、握手、CTAP 引擎全部复用 Rust 核心；
//! - 密钥操作通过 [`PlatformKeyStore`] 回调到 Kotlin（Android Keystore/StrongBox，签名级生物识别）；
//! - 审批/配对确认通过"待处理队列"暴露给 UI 轮询，避免跨语言阻塞式回调带来的线程问题。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::audit::AuditLog;
use crate::authn::keystore::{CoseKey, CredentialKeyStore};
use crate::authn::store::AuthnDb;
use crate::authn::{EngineConfig, SoftwareAuthenticator};
use crate::pairing::PairingWindow;
use crate::proto::control::{caps, ApprovalMode};
use crate::store::AppStore;
use crate::transport::Identity;
use crate::tunnel::provider::{ApprovalOutcome, ApprovalProvider, ApprovalRequest};
use crate::tunnel::{serve_connection, ServerContext};
use serde_json::json;

/// 跨语言错误类型。
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum HusecError {
    #[error("{detail}")]
    Message { detail: String },
}

fn err(msg: impl Into<String>) -> HusecError {
    HusecError::Message { detail: msg.into() }
}

/// 平台密钥回调（Kotlin 实现）。
#[uniffi::export(callback_interface)]
pub trait PlatformKeyStore: Send + Sync {
    /// 生成 ES256 密钥对，返回公钥坐标（32 字节大端）。
    fn generate(&self, cred_id: Vec<u8>) -> Result<PlatformKey, HusecError>;
    /// 在 Keystore/TEE 内签名；`require_uv = true` 时必须触发生物识别。
    /// 返回 ASN.1 DER 编码的签名。
    fn sign(
        &self,
        cred_id: Vec<u8>,
        message: Vec<u8>,
        require_uv: bool,
    ) -> Result<Vec<u8>, HusecError>;
    fn delete(&self, cred_id: Vec<u8>) -> Result<(), HusecError>;
    /// 设备是否提供强生物识别。
    fn uv_available(&self) -> bool;
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PlatformKey {
    pub x: Vec<u8>,
    pub y: Vec<u8>,
    pub alg: i64,
}

struct ForeignKeyStore {
    inner: Box<dyn PlatformKeyStore>,
}

impl CredentialKeyStore for ForeignKeyStore {
    fn generate(&self, cred_id: &[u8]) -> Result<CoseKey, String> {
        let key = self
            .inner
            .generate(cred_id.to_vec())
            .map_err(|e| e.to_string())?;
        Ok(CoseKey {
            alg: key.alg,
            crv: 1,
            x: key.x,
            y: key.y,
        })
    }

    fn sign(&self, cred_id: &[u8], message: &[u8], require_uv: bool) -> Result<Vec<u8>, String> {
        self.inner
            .sign(cred_id.to_vec(), message.to_vec(), require_uv)
            .map_err(|e| e.to_string())
    }

    fn delete(&self, cred_id: &[u8]) -> Result<(), String> {
        self.inner
            .delete(cred_id.to_vec())
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ServerConfig {
    pub state_dir: String,
    pub identity_path: String,
    pub listen_port: u16,
    /// `per_request` / `per_session` / `remember`
    pub approval_mode: String,
    pub remember_ttl_s: u64,
    pub idle_timeout_s: u64,
    pub max_frame_payload: u32,
    pub service_type: String,
    pub mdns: bool,
}

#[derive(Debug, Clone)]
struct PendingApproval {
    id: u64,
    peer_id: String,
    peer_label: String,
    rp_id: String,
    operation: String,
    uv_required: bool,
    granularity: String,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct PendingPairing {
    code: String,
    peer_id: String,
    fp_hex: String,
    expires_at: u64,
}

/// 审批队列：UI 轮询 + 决议。
struct AndroidApproval {
    pending: Mutex<Option<(PendingApproval, std::sync::mpsc::Sender<(bool, bool)>)>>,
    pairing: Mutex<Option<(PendingPairing, std::sync::mpsc::Sender<bool>)>>,
    counter: Mutex<u64>,
    uv_capable: AtomicBool,
}

impl AndroidApproval {
    fn new(uv_capable: bool) -> Self {
        Self {
            pending: Mutex::new(None),
            pairing: Mutex::new(None),
            counter: Mutex::new(1),
            uv_capable: AtomicBool::new(uv_capable),
        }
    }

    fn resolve(&self, id: u64, allow: bool, uv_done: bool) -> bool {
        let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let matched = guard.as_ref().map(|(p, _)| p.id == id).unwrap_or(false);
        if matched {
            if let Some((_, tx)) = guard.take() {
                let _ = tx.send((allow, uv_done));
            }
        }
        matched
    }

    fn resolve_pairing(&self, accept: bool) -> bool {
        let mut guard = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, tx)) = guard.take() {
            let _ = tx.send(accept);
            return true;
        }
        false
    }

    fn list(&self) -> String {
        let guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let items: Vec<_> = guard
            .as_ref()
            .map(|(p, _)| {
                vec![json!({
                    "id": p.id,
                    "peer_id": p.peer_id,
                    "peer_label": p.peer_label,
                    "rp_id": p.rp_id,
                    "operation": p.operation,
                    "uv_required": p.uv_required,
                    "granularity": p.granularity,
                    "expires_at": p.expires_at,
                })]
            })
            .unwrap_or_default();
        serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
    }

    fn pairing_list(&self) -> String {
        let guard = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
        let items: Vec<_> = guard
            .as_ref()
            .map(|(p, _)| {
                vec![json!({
                    "code": p.code,
                    "peer_id": p.peer_id,
                    "fp": p.fp_hex,
                    "expires_at": p.expires_at,
                })]
            })
            .unwrap_or_default();
        serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
    }
}

impl ApprovalProvider for AndroidApproval {
    fn approve(&self, req: &ApprovalRequest) -> ApprovalOutcome {
        let mode = match req.granularity {
            ApprovalMode::PerRequest => "per_request",
            ApprovalMode::PerSession => "per_session",
            ApprovalMode::Remember => "remember",
        };
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let id = {
                let mut c = self.counter.lock().unwrap_or_else(|e| e.into_inner());
                let id = *c;
                *c += 1;
                id
            };
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some((
                PendingApproval {
                    id,
                    peer_id: req.peer_id.clone(),
                    peer_label: req.peer_label.clone(),
                    rp_id: req.rp_id.clone(),
                    operation: req.operation.clone(),
                    uv_required: req.uv_required,
                    granularity: mode.to_string(),
                    expires_at: crate::util::now_unix() + req.timeout.as_secs(),
                },
                tx,
            ));
        }
        tracing::info!(rp = %req.rp_id, uv = req.uv_required, "等待 Android 侧审批");

        let uv_capable = self.uv_capable.load(Ordering::SeqCst);
        let outcome = match rx.recv_timeout(req.timeout) {
            Ok((allowed, uv_done)) => {
                if allowed {
                    let uv = if req.uv_required {
                        uv_done && uv_capable
                    } else {
                        uv_done
                    };
                    if req.uv_required && !uv {
                        ApprovalOutcome::denied()
                    } else {
                        ApprovalOutcome::allowed(uv, true, req.granularity)
                    }
                } else {
                    ApprovalOutcome::denied()
                }
            }
            Err(_) => ApprovalOutcome::denied(),
        };
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        outcome
    }

    fn confirm_pairing(&self, code: &str, peer_id: &str, fp: &[u8; 32]) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let mut guard = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some((
                PendingPairing {
                    code: code.to_string(),
                    peer_id: peer_id.to_string(),
                    fp_hex: hex::encode(fp),
                    expires_at: crate::util::now_unix() + 90,
                },
                tx,
            ));
        }
        let ok = rx.recv_timeout(Duration::from_secs(90)).unwrap_or(false);
        let mut guard = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
        ok
    }
}

#[derive(uniffi::Object)]
pub struct AuthnServer {
    identity_fp: String,
    approval: Arc<AndroidApproval>,
    pairing: Arc<PairingWindow>,
    store: Arc<AppStore>,
    engine: Arc<SoftwareAuthenticator>,
    endpoint: quinn::Endpoint,
    stopped: Arc<AtomicBool>,
    audit: Arc<AuditLog>,
    audit_dir: std::path::PathBuf,
    _runtime: Arc<tokio::runtime::Runtime>,
}

#[uniffi::export]
impl AuthnServer {
    /// 启动远程认证器服务。
    #[uniffi::constructor]
    pub fn start(
        cfg: ServerConfig,
        keys: Box<dyn PlatformKeyStore>,
    ) -> Result<Arc<Self>, HusecError> {
        let state_dir = std::path::PathBuf::from(&cfg.state_dir);
        std::fs::create_dir_all(&state_dir).map_err(|e| err(format!("创建目录失败: {e}")))?;

        let identity = Arc::new(
            Identity::load_or_create(std::path::Path::new(&cfg.identity_path))
                .map_err(|e| err(format!("加载身份失败: {e}")))?,
        );
        let my_fp = identity.fingerprint().unwrap_or([0u8; 32]);

        let audit = Arc::new(
            AuditLog::open(&state_dir.join("audit"), 20 * 1024 * 1024, 90)
                .map_err(|e| err(format!("审计初始化失败: {e}")))?,
        );
        let store = Arc::new(AppStore::open(&state_dir.join("husec.db")).map_err(err)?);
        let db = AuthnDb::open(&state_dir.join("authn.db")).map_err(err)?;

        let uv_capable = keys.uv_available();
        let key_store = Arc::new(ForeignKeyStore { inner: keys });

        let engine_cfg = EngineConfig {
            aaguid: {
                let mut a = [0u8; 16];
                a.copy_from_slice(&my_fp[..16]);
                a
            },
            rk_enabled: true,
            uv_enabled: uv_capable,
            transports: vec!["internal".into()],
            max_credentials: 100,
            require_uv_for_rk: false,
        };
        let engine = Arc::new(SoftwareAuthenticator::new(
            engine_cfg,
            Arc::new(db.credentials()),
            key_store,
            Arc::new(db.pins()),
        ));

        let approval = Arc::new(AndroidApproval::new(uv_capable));
        let pairing = Arc::new(PairingWindow::new());
        let mode = match cfg.approval_mode.as_str() {
            "per_session" => ApprovalMode::PerSession,
            "remember" => ApprovalMode::Remember,
            _ => ApprovalMode::PerRequest,
        };

        let server_caps = caps::RESIDENT_KEY
            | caps::BUILTIN_UV
            | caps::CLIENT_PIN
            | caps::SOFTWARE_BACKEND
            | caps::APPROVAL_REMEMBER
            | caps::APPROVAL_PER_SESSION;

        let ctx = Arc::new(ServerContext {
            my_fp,
            authn: engine.clone(),
            store: store.clone(),
            audit: audit.clone(),
            approval: approval.clone(),
            pairing: pairing.clone(),
            caps: server_caps,
            approval_mode: mode,
            approval_timeout: Duration::from_secs(60),
            remember_ttl_s: cfg.remember_ttl_s.max(60),
            max_frame_payload: cfg.max_frame_payload as usize,
            idle_timeout: Duration::from_secs(cfg.idle_timeout_s.max(30)),
            session_max: Duration::from_secs(43_200),
        });

        let addr = std::net::SocketAddr::from(([0, 0, 0, 0], cfg.listen_port));
        let endpoint = crate::transport::server_endpoint(
            &identity,
            addr,
            Duration::from_secs(cfg.idle_timeout_s.max(30)),
        )
        .map_err(|e| err(format!("启动监听失败: {e}")))?;

        if cfg.mdns {
            let instance = format!("husec-android-{:08x}", rand::random::<u32>());
            if let Err(e) = crate::mdns::Advertiser::start(
                &cfg.service_type,
                &instance,
                "husec-android.local.",
                cfg.listen_port,
                crate::PROTO_VER,
                server_caps,
            ) {
                tracing::warn!(error = %e, "mDNS 广播失败");
            }
        }

        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .build()
                .map_err(|e| err(format!("创建运行时失败: {e}")))?,
        );
        let ep = endpoint.clone();
        let ctx2 = ctx.clone();
        runtime.spawn(async move {
            loop {
                let Some(conn) = ep.accept().await else { break };
                let ctx = ctx2.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = conn.await {
                        let _ = serve_connection(conn, ctx).await;
                    }
                });
            }
        });

        audit.write(&crate::audit::AuditEvent::new(
            "remote->local",
            "server_start",
            "ok",
        ));

        Ok(Arc::new(Self {
            identity_fp: hex::encode(my_fp),
            approval,
            pairing,
            store,
            engine,
            endpoint,
            stopped: Arc::new(AtomicBool::new(false)),
            audit,
            audit_dir: state_dir.join("audit"),
            _runtime: runtime,
        }))
    }

    /// 本机证书指纹（SPKI SHA-256，十六进制）。
    pub fn fingerprint(&self) -> String {
        self.identity_fp.clone()
    }

    /// 打开配对窗口，返回 6 位码（显示在 B 屏幕上）。
    pub fn open_pairing(&self) -> String {
        self.pairing.open().code
    }

    pub fn close_pairing(&self) {
        self.pairing.close();
    }

    /// 等待 UI 确认的配对请求（JSON 数组）。
    pub fn pending_pairings(&self) -> String {
        self.approval.pairing_list()
    }

    pub fn resolve_pairing(&self, accept: bool) -> bool {
        self.approval.resolve_pairing(accept)
    }

    /// 待审批的远程请求（JSON 数组）。
    pub fn pending_approvals(&self) -> String {
        self.approval.list()
    }

    /// UI 完成（或未完成）UV 后调用。
    pub fn resolve_approval(&self, id: u64, allow: bool, uv_done: bool) -> bool {
        self.approval.resolve(id, allow, uv_done)
    }

    /// 凭据与配对数量等状态（JSON）。
    pub fn status(&self) -> String {
        let credentials = self.engine.credentials().count().unwrap_or(0);
        let pairings = self.store.pairing_count().unwrap_or(0);
        serde_json::to_string(&json!({
            "fingerprint": self.identity_fp,
            "credentials": credentials,
            "pairings": pairings,
            "pin_set": self.engine.pin_set(),
            "uv_available": self.engine.config().uv_enabled,
        }))
        .unwrap_or_else(|_| "{}".into())
    }

    /// 已配对设备（JSON 数组）。
    pub fn peers(&self) -> String {
        match self.store.list_pairings() {
            Ok(list) => serde_json::to_string(
                &list
                    .iter()
                    .map(|p| {
                        json!({
                            "peer_id": p.peer_id,
                            "label": p.label,
                            "fp": p.spki_sha256,
                            "created_at": p.created_at,
                            "last_seen": p.last_seen,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".into()),
            Err(_) => "[]".into(),
        }
    }

    pub fn revoke_peer(&self, peer_id: String) -> bool {
        self.store.revoke_pairing(&peer_id).unwrap_or(false)
    }

    /// 审计尾部（JSON 数组，已脱敏）。
    pub fn audit_tail(&self, n: u32) -> String {
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&self.audit_dir)
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        files.sort();
        let Some(last) = files.last() else {
            return "[]".into();
        };
        let text = std::fs::read_to_string(last).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(n as usize);
        format!("[{}]", lines[start..].join(","))
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.endpoint.close(0u32.into(), b"stop");
        self.audit.write(&crate::audit::AuditEvent::new(
            "remote->local",
            "server_stop",
            "ok",
        ));
    }
}

/// 版本信息（UI 展示）。
#[uniffi::export]
pub fn core_version() -> String {
    format!("husec-core {}", env!("CARGO_PKG_VERSION"))
}

/// 供 UI 显示的能力探测结果。
#[uniffi::export]
pub fn uv_capable(available: bool) -> bool {
    available
}
