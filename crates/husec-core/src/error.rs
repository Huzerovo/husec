//! 错误类型与 CTAP 状态码映射（对应 PROTOCOL.md §9）。

use crate::ctap::status as ctap_status;

/// 隧道层错误码（PROTOCOL.md §9.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    #[error("远程设备不可达")]
    RemoteUnreachable,
    #[error("握手失败")]
    HandshakeFailed,
    #[error("对端身份不匹配")]
    PeerIdMismatch,
    #[error("会话已过期")]
    SessionExpired,
    #[error("检测到重放")]
    ReplayDetected,
    #[error("用户拒绝")]
    UserDenied,
    #[error("需要用户验证")]
    UvRequired,
    #[error("帧过大")]
    FrameTooLarge,
    #[error("策略阻止")]
    PolicyBlocked,
    #[error("后端不可用")]
    BackendUnavailable,
    #[error("协议版本不匹配")]
    VersionMismatch,
    #[error("帧结构非法")]
    FrameInvalid,
    #[error("序号跳变")]
    SeqGap,
    #[error("配对失败")]
    PairingFailed,
    #[error("需要配对")]
    PairingRequired,
    #[error("上下文与 CTAP 内容不符")]
    ContextMismatch,
    #[error("会话数超限")]
    SessionLimit,
    #[error("操作已取消")]
    Cancelled,
    #[error("内部错误")]
    Internal,
}

impl TunnelError {
    pub fn code(self) -> u16 {
        use TunnelError::*;
        match self {
            RemoteUnreachable => 0x0001,
            HandshakeFailed => 0x0002,
            PeerIdMismatch => 0x0003,
            SessionExpired => 0x0004,
            ReplayDetected => 0x0005,
            UserDenied => 0x0006,
            UvRequired => 0x0007,
            FrameTooLarge => 0x0008,
            PolicyBlocked => 0x0009,
            BackendUnavailable => 0x000A,
            VersionMismatch => 0x000B,
            FrameInvalid => 0x000C,
            SeqGap => 0x000D,
            PairingFailed => 0x000E,
            PairingRequired => 0x000F,
            ContextMismatch => 0x0010,
            SessionLimit => 0x0011,
            Cancelled => 0x0012,
            Internal => 0x0013,
        }
    }

    pub fn name(self) -> &'static str {
        use TunnelError::*;
        match self {
            RemoteUnreachable => "REMOTE_UNREACHABLE",
            HandshakeFailed => "HANDSHAKE_FAILED",
            PeerIdMismatch => "PEER_ID_MISMATCH",
            SessionExpired => "SESSION_EXPIRED",
            ReplayDetected => "REPLAY_DETECTED",
            UserDenied => "USER_DENIED",
            UvRequired => "UV_REQUIRED",
            FrameTooLarge => "FRAME_TOO_LARGE",
            PolicyBlocked => "POLICY_BLOCKED",
            BackendUnavailable => "BACKEND_UNAVAILABLE",
            VersionMismatch => "VERSION_MISMATCH",
            FrameInvalid => "FRAME_INVALID",
            SeqGap => "SEQ_GAP",
            PairingFailed => "PAIRING_FAILED",
            PairingRequired => "PAIRING_REQUIRED",
            ContextMismatch => "CONTEXT_MISMATCH",
            SessionLimit => "SESSION_LIMIT",
            Cancelled => "CANCELLED",
            Internal => "INTERNAL",
        }
    }

    pub fn from_code(code: u16) -> Option<Self> {
        use TunnelError::*;
        Some(match code {
            0x0001 => RemoteUnreachable,
            0x0002 => HandshakeFailed,
            0x0003 => PeerIdMismatch,
            0x0004 => SessionExpired,
            0x0005 => ReplayDetected,
            0x0006 => UserDenied,
            0x0007 => UvRequired,
            0x0008 => FrameTooLarge,
            0x0009 => PolicyBlocked,
            0x000A => BackendUnavailable,
            0x000B => VersionMismatch,
            0x000C => FrameInvalid,
            0x000D => SeqGap,
            0x000E => PairingFailed,
            0x000F => PairingRequired,
            0x0010 => ContextMismatch,
            0x0011 => SessionLimit,
            0x0012 => Cancelled,
            0x0013 => Internal,
            _ => return None,
        })
    }

    /// 映射到 CTAP 状态码（PROTOCOL.md §9.2），集中在此以便单元测试。
    pub fn ctap_status(self) -> u8 {
        use TunnelError::*;
        match self {
            UserDenied => ctap_status::CTAP2_ERR_OPERATION_DENIED,
            UvRequired => ctap_status::CTAP2_ERR_UV_BLOCKED,
            PolicyBlocked => ctap_status::CTAP2_ERR_NOT_ALLOWED,
            Cancelled => ctap_status::CTAP2_ERR_KEEPALIVE_CANCEL,
            _ => ctap_status::CTAP1_ERR_OTHER,
        }
    }
}

/// 后端错误：要么是不可用的原因，要么是可直接回给浏览器的原始 CTAP 响应。
#[derive(Debug, Clone)]
pub enum BackendError {
    Unavailable(String),
    /// 已经构造好的完整 CTAP 响应（状态字节 + CBOR）。
    Ctap(Vec<u8>),
    Denied,
    Cancelled,
    Policy(String),
    Internal(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::Unavailable(s) => write!(f, "后端不可用: {s}"),
            BackendError::Ctap(b) => write!(f, "CTAP 错误响应: {} 字节", b.len()),
            BackendError::Denied => write!(f, "用户拒绝"),
            BackendError::Cancelled => write!(f, "操作已取消"),
            BackendError::Policy(s) => write!(f, "策略拒绝: {s}"),
            BackendError::Internal(s) => write!(f, "内部错误: {s}"),
        }
    }
}

impl std::error::Error for BackendError {}

impl BackendError {
    pub fn tunnel_error(&self) -> TunnelError {
        match self {
            BackendError::Unavailable(_) => TunnelError::BackendUnavailable,
            BackendError::Denied => TunnelError::UserDenied,
            BackendError::Cancelled => TunnelError::Cancelled,
            BackendError::Policy(_) => TunnelError::PolicyBlocked,
            BackendError::Ctap(_) | BackendError::Internal(_) => TunnelError::Internal,
        }
    }
}
