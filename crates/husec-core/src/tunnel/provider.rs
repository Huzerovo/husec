//! 设备 B 的审批回调。

use std::time::Duration;

use crate::proto::control::ApprovalMode;

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    /// 已配对的对端标识。
    pub peer_id: String,
    pub peer_label: String,
    pub rp_id: String,
    /// `makeCredential` / `getAssertion` 等。
    pub operation: String,
    /// RP 或 CTAP 参数要求 UV。
    pub uv_required: bool,
    /// B 必须自行完成用户存在确认。
    pub up_required: bool,
    pub timeout: Duration,
    pub granularity: ApprovalMode,
}

#[derive(Debug, Clone, Copy)]
pub struct ApprovalOutcome {
    pub allowed: bool,
    /// 是否真的完成了本地 UV（A 的提示不可信，这里只能是本地结果）。
    pub uv: bool,
    pub up: bool,
    pub granularity: ApprovalMode,
}

impl ApprovalOutcome {
    pub fn denied() -> Self {
        Self {
            allowed: false,
            uv: false,
            up: false,
            granularity: ApprovalMode::PerRequest,
        }
    }

    pub fn allowed(uv: bool, up: bool, granularity: ApprovalMode) -> Self {
        Self {
            allowed: true,
            uv,
            up,
            granularity,
        }
    }
}

/// 平台审批实现。必须是**同步阻塞**的：调用方会放到阻塞线程池执行。
pub trait ApprovalProvider: Send + Sync {
    fn approve(&self, req: &ApprovalRequest) -> ApprovalOutcome;

    /// 配对时要求本地用户核对并确认对端指纹。
    fn confirm_pairing(&self, _code: &str, _peer_id: &str, _fp: &[u8; 32]) -> bool {
        true
    }
}

/// 自动拒绝（未配置 UI 时的安全默认）。
pub struct DenyAll;

impl ApprovalProvider for DenyAll {
    fn approve(&self, req: &ApprovalRequest) -> ApprovalOutcome {
        tracing::warn!(rp = %req.rp_id, "未配置审批 UI，拒绝请求");
        ApprovalOutcome::denied()
    }

    fn confirm_pairing(&self, _code: &str, _peer_id: &str, _fp: &[u8; 32]) -> bool {
        false
    }
}
