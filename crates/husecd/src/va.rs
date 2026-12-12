//! 虚拟 CTAP2 认证器：策略路由 + 后端分发 + 上下文绑定。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use husec_core::audit::{AuditEvent, AuditLog};
use husec_core::authn::OpContext;
use husec_core::backend::AuthenticatorBackend;
use husec_core::ctap::meta::{self, Operation};
use husec_core::ctap::status;
use husec_core::error::{BackendError, TunnelError};
use husec_core::policy::{BackendKind, PolicyEngine};
use tokio::sync::{mpsc, oneshot};

pub struct LocalApprovalRequest {
    pub id: u64,
    pub rp_id: String,
    pub operation: String,
    pub uv_required: bool,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct LocalApprovalResult {
    pub allowed: bool,
    /// 审批通道自身是否已完成 UV（仅研发用 AutoApprover 会置真）。
    pub uv: bool,
    /// UV 是否已被审批通道验证通过；为假时由后端用 `pin` 再做一次校验。
    pub uv_verified: bool,
    /// 软件后端 UV 所需的本地 PIN（仅在内存中传递，绝不落盘/记日志）。
    pub pin: Option<String>,
}

pub type ApprovalFuture = Pin<Box<dyn Future<Output = LocalApprovalResult> + Send + 'static>>;
type PendingApprovalSender = oneshot::Sender<(bool, Option<String>)>;

pub trait LocalApprover: Send + Sync {
    fn request(&self, req: LocalApprovalRequest) -> ApprovalFuture;
    fn cancel(&self) {}
    /// 供 IPC 展示的待处理请求。
    fn pending(&self) -> Vec<PendingApproval> {
        Vec::new()
    }
    fn resolve(&self, _id: u64, _allow: bool) -> bool {
        false
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingApproval {
    pub id: u64,
    pub rp_id: String,
    pub operation: String,
    pub uv_required: bool,
}

/// 一律拒绝（安全默认）。
pub struct DenyApprover;

impl LocalApprover for DenyApprover {
    fn request(&self, req: LocalApprovalRequest) -> ApprovalFuture {
        tracing::warn!(rp = %req.rp_id, "缺少本地审批通道，拒绝请求");
        Box::pin(async {
            LocalApprovalResult {
                allowed: false,
                uv: false,
                uv_verified: false,
                pin: None,
            }
        })
    }
}

/// 研发/自动化用：显式配置后才可启用。
pub struct AutoApprover {
    pub uv: bool,
}

impl LocalApprover for AutoApprover {
    fn request(&self, _req: LocalApprovalRequest) -> ApprovalFuture {
        let uv = self.uv;
        Box::pin(async move {
            LocalApprovalResult {
                allowed: true,
                uv,
                uv_verified: uv,
                pin: None,
            }
        })
    }
}

/// 通过 IPC 由 `husecctl approve` 处理的审批队列。
#[derive(Clone)]
pub struct ApprovalHub {
    inner: Arc<ApprovalInner>,
}

struct ApprovalInner {
    pending: Mutex<Option<(PendingApproval, PendingApprovalSender)>>,
    counter: AtomicU64,
}

impl Default for ApprovalHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalHub {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ApprovalInner {
                pending: Mutex::new(None),
                counter: AtomicU64::new(1),
            }),
        }
    }

    pub fn resolve(&self, id: u64, allow: bool) -> bool {
        self.resolve_with_pin(id, allow, None)
    }

    pub fn resolve_with_pin(&self, id: u64, allow: bool, pin: Option<String>) -> bool {
        let mut guard = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
        let matched = guard.as_ref().map(|(p, _)| p.id == id).unwrap_or(false);
        if matched {
            if let Some((_, tx)) = guard.take() {
                let _ = tx.send((allow, pin));
            }
        }
        matched
    }

    pub fn cancel(&self) {
        let mut guard = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, tx)) = guard.take() {
            let _ = tx.send((false, None));
        }
    }

    /// 按 ID 查询待审批项（供控制面在校验前检查 UV 要求）。
    pub fn find(&self, id: u64) -> Option<PendingApproval> {
        let mut guard = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .map(|(_, tx)| tx.is_closed())
            .unwrap_or(false)
        {
            let _ = guard.take();
            return None;
        }
        guard
            .as_ref()
            .filter(|(p, _)| p.id == id)
            .map(|(p, _)| p.clone())
    }

    pub fn pending(&self) -> Vec<PendingApproval> {
        let mut guard = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
        // 请求方已放弃（浏览器关闭、任务中止）时，及时清理，避免后续请求被
        // 永久判为“操作进行中”。
        if guard
            .as_ref()
            .map(|(_, tx)| tx.is_closed())
            .unwrap_or(false)
        {
            let _ = guard.take();
        }
        guard
            .as_ref()
            .map(|(p, _)| vec![p.clone()])
            .unwrap_or_default()
    }

    pub fn list(&self) -> Vec<PendingApproval> {
        self.pending()
    }
}

impl LocalApprover for ApprovalHub {
    fn request(&self, req: LocalApprovalRequest) -> ApprovalFuture {
        let id = self.inner.counter.fetch_add(1, Ordering::SeqCst);
        let pending = PendingApproval {
            id,
            rp_id: req.rp_id.clone(),
            operation: req.operation.clone(),
            uv_required: req.uv_required,
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, old)) = guard.take() {
                let _ = old.send((false, None));
            }
            *guard = Some((pending, tx));
        }
        tracing::info!(id, rp = %req.rp_id, op = %req.operation, "等待设备 A 本地确认（husecctl approve）");

        let inner = self.inner.clone();
        let timeout = req.timeout;
        Box::pin(async move {
            let (allowed, pin) = tokio::select! {
                res = rx => res.unwrap_or((false, None)),
                _ = tokio::time::sleep(timeout) => (false, None),
            };
            // 清理队列
            {
                let mut guard = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().map(|(p, _)| p.id == id).unwrap_or(false) {
                    let _ = guard.take();
                }
            }
            LocalApprovalResult {
                allowed,
                uv: false,
                uv_verified: false,
                pin,
            }
        })
    }

    fn cancel(&self) {
        ApprovalHub::cancel(self);
    }

    fn pending(&self) -> Vec<PendingApproval> {
        ApprovalHub::pending(self)
    }

    fn resolve(&self, id: u64, allow: bool) -> bool {
        ApprovalHub::resolve(self, id, allow)
    }
}

/// 审批为 UV 通过时，由调用方注入的 UV 结果。
pub struct ApprovalContext {
    pub uv: bool,
    pub up: bool,
}

pub struct VirtualAuthenticator {
    policy: Arc<PolicyEngine>,
    backends: HashMap<BackendKind, Arc<dyn AuthenticatorBackend>>,
    info_cache: Mutex<HashMap<BackendKind, Vec<u8>>>,
    audit: Arc<AuditLog>,
    approver: Arc<dyn LocalApprover>,
    keepalive_tx: Option<mpsc::UnboundedSender<Vec<[u8; 64]>>>,
    keepalive_ms: u64,
    cancelled: AtomicBool,
    fallback_order: Vec<BackendKind>,
    allow_remote_create: bool,
    require_uv: bool,
    /// file 后端没有硬件/密码学 UV：本地审批即视为完成 UV。
    uv_by_approval: bool,
}

impl VirtualAuthenticator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        policy: Arc<PolicyEngine>,
        backends: HashMap<BackendKind, Arc<dyn AuthenticatorBackend>>,
        audit: Arc<AuditLog>,
        approver: Arc<dyn LocalApprover>,
        keepalive_tx: Option<mpsc::UnboundedSender<Vec<[u8; 64]>>>,
        keepalive_ms: u64,
        uv_by_approval: bool,
    ) -> Self {
        let cfg = policy.config();
        Self {
            policy,
            backends,
            info_cache: Mutex::new(HashMap::new()),
            audit,
            approver,
            keepalive_tx,
            keepalive_ms,
            cancelled: AtomicBool::new(false),
            fallback_order: cfg.fallback_order,
            allow_remote_create: cfg.allow_remote_create,
            require_uv: false,
            uv_by_approval,
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.approver.cancel();
    }

    pub fn approver(&self) -> Arc<dyn LocalApprover> {
        self.approver.clone()
    }

    pub fn policy(&self) -> &Arc<PolicyEngine> {
        &self.policy
    }

    pub fn active_backend(&self) -> BackendKind {
        self.policy.active()
    }

    pub fn audit(&self) -> &Arc<AuditLog> {
        &self.audit
    }

    /// 消费审批前校验软件后端 PIN（仅软件/模拟后端具备本地 UV）。
    pub fn verify_local_uv(&self, pin: &str) -> bool {
        let kind = self.policy.active();
        self.backends
            .get(&kind)
            .map(|b| b.verify_local_uv(Some(pin)))
            .unwrap_or(false)
    }

    fn take_cancel(&self) -> bool {
        self.cancelled.swap(false, Ordering::SeqCst)
    }

    /// 处理一个原始 CTAP2 请求（无 CTAPHID 层）。
    pub async fn handle_ctap(&self, cid: u32, request: &[u8]) -> Vec<u8> {
        let meta = meta::parse_lossy(request);
        if matches!(meta.operation, Operation::Unsupported(_)) {
            return status::status_only(status::CTAP1_ERR_INVALID_COMMAND);
        }

        let selection = match self.policy.select(&meta) {
            Ok(s) => s,
            Err(e) => {
                self.audit.write(
                    &AuditEvent::new("local", meta.operation.name(), "policy_blocked")
                        .rp(meta.rp_id.as_deref().unwrap_or(""))
                        .err(TunnelError::PolicyBlocked.code()),
                );
                return status::status_only(e.tunnel_error().ctap_status());
            }
        };
        if selection.switch {
            let _ = self.policy.switch_active(selection.backend);
            if let Ok(mut cache) = self.info_cache.lock() {
                cache.remove(&selection.backend);
            }
            self.audit.write(
                &AuditEvent::new("local", "backend_switch", "ok")
                    .approval(selection.backend.name()),
            );
        }

        let mut kind = selection.backend;
        let mut last_err: Option<BackendError> = None;

        for attempt in 0..=self.fallback_order.len() {
            let Some(backend) = self.backends.get(&kind).cloned() else {
                last_err = Some(BackendError::Unavailable(format!(
                    "后端 {} 未启用",
                    kind.name()
                )));
                kind = match self.next_fallback(kind, attempt) {
                    Some(k) => k,
                    None => break,
                };
                continue;
            };

            let outcome = self
                .dispatch(
                    backend.clone(),
                    kind,
                    cid,
                    request,
                    &meta,
                    selection.require_uv,
                )
                .await;

            match outcome {
                Ok(resp) => {
                    tracing::debug!(
                        backend = kind.name(),
                        op = meta.operation.name(),
                        len = resp.len(),
                        first = resp.first().copied().unwrap_or(0xFF),
                        "VA 响应"
                    );
                    return resp;
                }
                Err(e) => {
                    tracing::warn!(backend = kind.name(), error = %e, "后端调用失败");
                    // 只有"不可用"才允许回退；策略/拒绝/上下文错误必须直接上报。
                    let retryable = matches!(e, BackendError::Unavailable(_));
                    last_err = Some(e);
                    match self.next_fallback(kind, attempt) {
                        Some(k) if kind == BackendKind::Remote && retryable => {
                            kind = k;
                            continue;
                        }
                        _ => break,
                    }
                }
            }
        }

        let err = last_err.unwrap_or(BackendError::Unavailable("无可用后端".into()));
        self.audit.write(
            &AuditEvent::new("local", meta.operation.name(), "backend_error")
                .rp(meta.rp_id.as_deref().unwrap_or(""))
                .err(err.tunnel_error().code()),
        );
        status::status_only(err.tunnel_error().ctap_status())
    }

    fn next_fallback(&self, current: BackendKind, attempt: usize) -> Option<BackendKind> {
        if attempt == 0 && current == BackendKind::Remote {
            return self
                .fallback_order
                .iter()
                .copied()
                .find(|k| *k != BackendKind::Remote && self.backends.contains_key(k));
        }
        None
    }

    async fn dispatch(
        &self,
        backend: Arc<dyn AuthenticatorBackend>,
        kind: BackendKind,
        cid: u32,
        request: &[u8],
        meta: &husec_core::ctap::meta::RequestMeta,
        require_uv: bool,
    ) -> Result<Vec<u8>, BackendError> {
        // 本地软件/模拟后端需要 A 侧用户确认
        let mut approval_ctx = ApprovalContext {
            uv: false,
            up: true,
        };
        if matches!(kind, BackendKind::Software | BackendKind::Mock)
            && meta.operation.is_signature_op()
        {
            // 同一认证器一次只允许一个进行中的操作：避免新请求把旧审批顶掉，
            // 导致浏览器重试、审批 ID 不断变化。
            if !self.approver.pending().is_empty() {
                return Ok(status::status_only(status::CTAP2_ERR_OPERATION_PENDING));
            }
            let req = LocalApprovalRequest {
                id: 0,
                rp_id: meta.rp_id.clone().unwrap_or_default(),
                operation: meta.operation.name().to_string(),
                uv_required: require_uv || meta.uv_required,
                timeout: Duration::from_secs(60),
            };
            let res = self.approver.request(req).await;
            if !res.allowed {
                return Ok(status::status_only(status::CTAP2_ERR_OPERATION_DENIED));
            }
            let need_uv = require_uv || meta.uv_required;
            if need_uv {
                // AutoApprover（仅研发）可自带 UV；file 后端没有独立 UV 载体，
                // 本地审批（用户显式 allow）即视为完成 UV；其余情况必须用 PIN 校验。
                let verified = res.uv_verified
                    || self.uv_by_approval
                    || backend.verify_local_uv(res.pin.as_deref());
                if !verified {
                    return Ok(status::status_only(status::CTAP2_ERR_UV_BLOCKED));
                }
                approval_ctx.uv = true;
            }
        }
        backend.set_context(OpContext {
            uv_granted: approval_ctx.uv,
            up_granted: approval_ctx.up,
        });

        if self.take_cancel() {
            return Ok(status::status_only(status::CTAP2_ERR_KEEPALIVE_CANCEL));
        }

        if meta.operation == Operation::GetInfo {
            let info = self.cached_info(backend.as_ref(), kind).await?;
            return Ok(info);
        }

        // 远程后端可能耗时较长：期间持续发送 CTAPHID keepalive
        let keepalive = self.spawn_keepalive(cid);
        if meta.operation == Operation::MakeCredential
            && kind == BackendKind::Remote
            && !self.allow_remote_create
        {
            if let Some(h) = keepalive.as_ref() {
                h.abort();
            }
            return Err(BackendError::Policy("未授权在远程设备创建凭据".into()));
        }
        let result = backend.handle_raw(request).await;
        // PIN 状态可能变化：getInfo 缓存必须失效
        if matches!(meta.operation, Operation::ClientPin | Operation::Reset) {
            if let Ok(mut cache) = self.info_cache.lock() {
                cache.remove(&kind);
            }
        }
        if let Some(h) = keepalive {
            h.abort();
        }
        result
    }

    async fn cached_info(
        &self,
        backend: &dyn AuthenticatorBackend,
        kind: BackendKind,
    ) -> Result<Vec<u8>, BackendError> {
        if let Ok(cache) = self.info_cache.lock() {
            if let Some(v) = cache.get(&kind) {
                return Ok(v.clone());
            }
        }
        let info = backend.get_info().await?;
        if let Ok(mut cache) = self.info_cache.lock() {
            cache.insert(kind, info.clone());
        }
        Ok(info)
    }

    fn spawn_keepalive(&self, cid: u32) -> Option<tokio::task::JoinHandle<()>> {
        let tx = self.keepalive_tx.clone()?;
        let interval = Duration::from_millis(self.keepalive_ms.max(20));
        Some(tokio::spawn(async move {
            loop {
                if tx.send(crate::hid::keepalive_packets(cid)).is_err() {
                    break;
                }
                tokio::time::sleep(interval).await;
            }
        }))
    }

    /// 供 selftest 使用：直接压入一个请求。
    pub async fn selftest(&self, request: &[u8]) -> Vec<u8> {
        self.handle_ctap(0, request).await
    }
}

/// 便捷：把后端结果规范化为 CTAP 响应。
pub fn normalize_response(resp: Result<Vec<u8>, BackendError>) -> Vec<u8> {
    match resp {
        Ok(v) => v,
        Err(e) => status::status_only(e.tunnel_error().ctap_status()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(uv_required: bool) -> LocalApprovalRequest {
        LocalApprovalRequest {
            id: 0,
            rp_id: "example.com".into(),
            operation: "makeCredential".into(),
            uv_required,
            timeout: Duration::from_secs(5),
        }
    }

    /// 审批列表中的 ID 必须能被精确解析；未匹配的 ID 不能影响现有请求。
    #[tokio::test]
    async fn approval_resolution_requires_matching_id() {
        let hub = ApprovalHub::new();
        let future = hub.request(request(true));

        let pending = hub.pending();
        assert_eq!(pending.len(), 1);
        let id = pending[0].id;
        assert!(pending[0].uv_required);
        assert!(hub.find(id).is_some());
        assert!(hub.find(id + 1000).is_none());

        assert!(!hub.resolve(id + 1000, true), "错误的 ID 不应匹配");
        assert!(!hub.pending().is_empty(), "错误的 ID 不能消费待审批项");

        assert!(hub.resolve(id, true));
        let result = future.await;
        assert!(result.allowed);
        // 审批队列本身不完成 UV；必须由后端用 PIN 校验。
        assert!(!result.uv_verified);
        assert!(hub.pending().is_empty());
    }

    /// 浏览器/任务放弃后，待审批项必须被清理，不能让后续请求一直 BUSY。
    #[tokio::test]
    async fn abandoned_request_is_cleaned_up() {
        let hub = ApprovalHub::new();
        let future = hub.request(request(false));
        assert_eq!(hub.pending().len(), 1);
        drop(future);
        assert!(hub.pending().is_empty(), "已放弃的请求不应残留");
        assert!(hub.find(1).is_none());
    }
}
