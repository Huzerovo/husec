//! 控制帧消息（PROTOCOL.md §8）。

use crate::ctap::cbor::{self, Value};
use crate::error::TunnelError;

pub const MAX_CONTROL_PAYLOAD: usize = 4096;
pub const MAX_PAIR_PAYLOAD: usize = 8192;

pub mod caps {
    pub const RESIDENT_KEY: u32 = 1 << 0;
    pub const BUILTIN_UV: u32 = 1 << 1;
    pub const CLIENT_PIN: u32 = 1 << 2;
    pub const HARDWARE_BACKEND: u32 = 1 << 3;
    pub const SOFTWARE_BACKEND: u32 = 1 << 4;
    pub const APPROVAL_REMEMBER: u32 = 1 << 5;
    pub const APPROVAL_PER_SESSION: u32 = 1 << 6;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMode {
    PerRequest,
    PerSession,
    Remember,
}

impl ApprovalMode {
    pub fn code(self) -> u8 {
        match self {
            ApprovalMode::PerRequest => 0,
            ApprovalMode::PerSession => 1,
            ApprovalMode::Remember => 2,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(ApprovalMode::PerRequest),
            1 => Some(ApprovalMode::PerSession),
            2 => Some(ApprovalMode::Remember),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ApprovalMode::PerRequest => "per_request",
            ApprovalMode::PerSession => "per_session",
            ApprovalMode::Remember => "remember",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    SessionInit {
        ver: u8,
        a_nonce: [u8; 32],
        caps: u32,
        peer_id: Option<String>,
    },
    SessionAccept {
        ver: u8,
        sel_ver: u8,
        b_nonce: [u8; 32],
        session_id: [u8; 16],
        caps: u32,
        approval_mode: u8,
    },
    SessionOpen {
        session_id: [u8; 16],
        auth_tag: [u8; 32],
    },
    SessionReady,
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Cancel {
        reason: u8,
    },
    Close {
        code: u16,
        reason: Option<String>,
    },
    AuthRequired {
        method: u8,
        timeout_s: u16,
    },
    UserApproval {
        uv_hint: bool,
        up_hint: bool,
        note: Option<String>,
    },
    ApprovalRequest {
        rp_id: String,
        op: u8,
        granularity: u8,
        expires_at: u64,
    },
    ApprovalResult {
        result: u8,
        granularity: u8,
    },
    UvHint {
        done: bool,
    },
    PairBegin {
        ver: u8,
        a_nonce: [u8; 32],
        spki_a: [u8; 32],
    },
    PairChallenge {
        ver: u8,
        b_nonce: [u8; 32],
        spki_b: [u8; 32],
        code_id: [u8; 8],
    },
    PairProve {
        side: u8,
        proof: [u8; 32],
    },
    PairResult {
        ok: bool,
        fp_a: Option<[u8; 32]>,
        fp_b: Option<[u8; 32]>,
    },
    PairConfirm,
}

macro_rules! tag {
    ($name:literal) => {
        $name
    };
}

impl ControlMessage {
    pub fn tag(&self) -> &'static str {
        use ControlMessage::*;
        match self {
            SessionInit { .. } => tag!("SESSION_INIT"),
            SessionAccept { .. } => tag!("SESSION_ACCEPT"),
            SessionOpen { .. } => tag!("SESSION_OPEN"),
            SessionReady => tag!("SESSION_READY"),
            Ping { .. } => tag!("PING"),
            Pong { .. } => tag!("PONG"),
            Cancel { .. } => tag!("CANCEL"),
            Close { .. } => tag!("CLOSE"),
            AuthRequired { .. } => tag!("AUTH_REQUIRED"),
            UserApproval { .. } => tag!("USER_APPROVAL"),
            ApprovalRequest { .. } => tag!("APPROVAL_REQUEST"),
            ApprovalResult { .. } => tag!("APPROVAL_RESULT"),
            UvHint { .. } => tag!("UV_HINT"),
            PairBegin { .. } => tag!("PAIR_BEGIN"),
            PairChallenge { .. } => tag!("PAIR_CHALLENGE"),
            PairProve { .. } => tag!("PAIR_PROVE"),
            PairResult { .. } => tag!("PAIR_RESULT"),
            PairConfirm => tag!("PAIR_CONFIRM"),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        use ControlMessage::*;
        let pairs: Vec<(&str, Value)> = match self {
            SessionInit {
                ver,
                a_nonce,
                caps,
                peer_id,
            } => {
                let mut v = vec![
                    ("ver", Value::Integer((*ver as i64).into())),
                    ("a_nonce", Value::Bytes(a_nonce.to_vec())),
                    ("caps", Value::Integer((*caps as i64).into())),
                ];
                if let Some(p) = peer_id {
                    v.push(("peer_id", Value::Text(p.clone())));
                }
                v
            }
            SessionAccept {
                ver,
                sel_ver,
                b_nonce,
                session_id,
                caps,
                approval_mode,
            } => vec![
                ("ver", Value::Integer((*ver as i64).into())),
                ("sel_ver", Value::Integer((*sel_ver as i64).into())),
                ("b_nonce", Value::Bytes(b_nonce.to_vec())),
                ("session_id", Value::Bytes(session_id.to_vec())),
                ("caps", Value::Integer((*caps as i64).into())),
                (
                    "approval_mode",
                    Value::Integer((*approval_mode as i64).into()),
                ),
            ],
            SessionOpen {
                session_id,
                auth_tag,
            } => vec![
                ("session_id", Value::Bytes(session_id.to_vec())),
                ("auth_tag", Value::Bytes(auth_tag.to_vec())),
            ],
            SessionReady => vec![],
            Ping { nonce } => vec![("nonce", Value::Integer((*nonce).into()))],
            Pong { nonce } => vec![("nonce", Value::Integer((*nonce).into()))],
            Cancel { reason } => vec![("reason", Value::Integer((*reason as i64).into()))],
            Close { code, reason } => {
                let mut v = vec![("code", Value::Integer((*code as i64).into()))];
                if let Some(r) = reason {
                    v.push(("reason", Value::Text(r.clone())));
                }
                v
            }
            AuthRequired { method, timeout_s } => vec![
                ("method", Value::Integer((*method as i64).into())),
                ("timeout_s", Value::Integer((*timeout_s as i64).into())),
            ],
            UserApproval {
                uv_hint,
                up_hint,
                note,
            } => {
                let mut v = vec![
                    ("uv_hint", Value::Bool(*uv_hint)),
                    ("up_hint", Value::Bool(*up_hint)),
                ];
                if let Some(n) = note {
                    v.push(("note", Value::Text(n.clone())));
                }
                v
            }
            ApprovalRequest {
                rp_id,
                op,
                granularity,
                expires_at,
            } => vec![
                ("rp_id", Value::Text(rp_id.clone())),
                ("op", Value::Integer((*op as i64).into())),
                ("granularity", Value::Integer((*granularity as i64).into())),
                ("expires_at", Value::Integer((*expires_at).into())),
            ],
            ApprovalResult {
                result,
                granularity,
            } => vec![
                ("result", Value::Integer((*result as i64).into())),
                ("granularity", Value::Integer((*granularity as i64).into())),
            ],
            UvHint { done } => vec![("done", Value::Bool(*done))],
            PairBegin {
                ver,
                a_nonce,
                spki_a,
            } => vec![
                ("ver", Value::Integer((*ver as i64).into())),
                ("a_nonce", Value::Bytes(a_nonce.to_vec())),
                ("spki_a", Value::Bytes(spki_a.to_vec())),
            ],
            PairChallenge {
                ver,
                b_nonce,
                spki_b,
                code_id,
            } => vec![
                ("ver", Value::Integer((*ver as i64).into())),
                ("b_nonce", Value::Bytes(b_nonce.to_vec())),
                ("spki_b", Value::Bytes(spki_b.to_vec())),
                ("code_id", Value::Bytes(code_id.to_vec())),
            ],
            PairProve { side, proof } => vec![
                ("side", Value::Integer((*side as i64).into())),
                ("proof", Value::Bytes(proof.to_vec())),
            ],
            PairResult { ok, fp_a, fp_b } => {
                let mut v = vec![("ok", Value::Bool(*ok))];
                if let Some(f) = fp_a {
                    v.push(("fp_a", Value::Bytes(f.to_vec())));
                }
                if let Some(f) = fp_b {
                    v.push(("fp_b", Value::Bytes(f.to_vec())));
                }
                v
            }
            PairConfirm => vec![],
        };

        let mut all = Vec::with_capacity(pairs.len() + 1);
        all.push(("t", Value::Text(self.tag().to_string())));
        all.extend(pairs);
        let map = Value::Map(
            all.into_iter()
                .map(|(k, v)| (Value::Text(k.to_string()), v))
                .collect(),
        );
        cbor::encode(&cbor::canonicalize(map))
    }

    pub fn decode(payload: &[u8]) -> Result<Self, TunnelError> {
        let v = cbor::decode_canonical(payload).map_err(|_| TunnelError::FrameInvalid)?;
        let t = get_text(&v, "t").ok_or(TunnelError::FrameInvalid)?;
        use ControlMessage::*;
        let msg = match t {
            "SESSION_INIT" => SessionInit {
                ver: get_u8(&v, "ver")?,
                a_nonce: get_arr32(&v, "a_nonce")?,
                caps: get_u32(&v, "caps")?,
                peer_id: get_text(&v, "peer_id").map(|s| s.to_string()),
            },
            "SESSION_ACCEPT" => SessionAccept {
                ver: get_u8(&v, "ver")?,
                sel_ver: get_u8(&v, "sel_ver")?,
                b_nonce: get_arr32(&v, "b_nonce")?,
                session_id: get_arr16(&v, "session_id")?,
                caps: get_u32(&v, "caps")?,
                approval_mode: get_u8(&v, "approval_mode")?,
            },
            "SESSION_OPEN" => SessionOpen {
                session_id: get_arr16(&v, "session_id")?,
                auth_tag: get_arr32(&v, "auth_tag")?,
            },
            "SESSION_READY" => SessionReady,
            "PING" => Ping {
                nonce: get_u64(&v, "nonce")?,
            },
            "PONG" => Pong {
                nonce: get_u64(&v, "nonce")?,
            },
            "CANCEL" => Cancel {
                reason: get_u8(&v, "reason")?,
            },
            "CLOSE" => Close {
                code: get_u16(&v, "code")?,
                reason: get_text(&v, "reason").map(|s| s.to_string()),
            },
            "AUTH_REQUIRED" => AuthRequired {
                method: get_u8(&v, "method")?,
                timeout_s: get_u16(&v, "timeout_s")?,
            },
            "USER_APPROVAL" => UserApproval {
                uv_hint: get_bool(&v, "uv_hint")?,
                up_hint: get_bool(&v, "up_hint")?,
                note: get_text(&v, "note").map(|s| s.to_string()),
            },
            "APPROVAL_REQUEST" => ApprovalRequest {
                rp_id: get_text(&v, "rp_id")
                    .ok_or(TunnelError::FrameInvalid)?
                    .to_string(),
                op: get_u8(&v, "op")?,
                granularity: get_u8(&v, "granularity")?,
                expires_at: get_u64(&v, "expires_at")?,
            },
            "APPROVAL_RESULT" => ApprovalResult {
                result: get_u8(&v, "result")?,
                granularity: get_u8(&v, "granularity")?,
            },
            "UV_HINT" => UvHint {
                done: get_bool(&v, "done")?,
            },
            "PAIR_BEGIN" => PairBegin {
                ver: get_u8(&v, "ver")?,
                a_nonce: get_arr32(&v, "a_nonce")?,
                spki_a: get_arr32(&v, "spki_a")?,
            },
            "PAIR_CHALLENGE" => PairChallenge {
                ver: get_u8(&v, "ver")?,
                b_nonce: get_arr32(&v, "b_nonce")?,
                spki_b: get_arr32(&v, "spki_b")?,
                code_id: get_arr8(&v, "code_id")?,
            },
            "PAIR_PROVE" => PairProve {
                side: get_u8(&v, "side")?,
                proof: get_arr32(&v, "proof")?,
            },
            "PAIR_RESULT" => PairResult {
                ok: get_bool(&v, "ok")?,
                fp_a: get_opt_arr32(&v, "fp_a")?,
                fp_b: get_opt_arr32(&v, "fp_b")?,
            },
            "PAIR_CONFIRM" => PairConfirm,
            _ => return Err(TunnelError::FrameInvalid),
        };
        Ok(msg)
    }

    /// 编码 ERROR 帧载荷（`{code, detail?}`，不带 `t`）。
    pub fn encode_error(err: TunnelError, detail: Option<&str>) -> Vec<u8> {
        let mut pairs = vec![("code", Value::Integer((err.code() as i64).into()))];
        if let Some(d) = detail {
            let safe = crate::util::trim_for_log(d, 200);
            pairs.push(("detail", Value::Text(safe)));
        }
        let map = Value::Map(
            pairs
                .into_iter()
                .map(|(k, v)| (Value::Text(k.to_string()), v))
                .collect(),
        );
        cbor::encode(&cbor::canonicalize(map))
    }

    pub fn decode_error(payload: &[u8]) -> Result<(TunnelError, Option<String>), TunnelError> {
        let v = cbor::decode(payload).map_err(|_| TunnelError::FrameInvalid)?;
        let code = get_u16(&v, "code")?;
        let err = TunnelError::from_code(code).ok_or(TunnelError::FrameInvalid)?;
        Ok((err, get_text(&v, "detail").map(|s| s.to_string())))
    }

    /// 是否属于配对阶段消息。
    pub fn is_pairing(&self) -> bool {
        use ControlMessage::*;
        matches!(
            self,
            PairBegin { .. }
                | PairChallenge { .. }
                | PairProve { .. }
                | PairResult { .. }
                | PairConfirm
        )
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    if let Value::Map(entries) = v {
        for (k, val) in entries {
            if cbor::as_text(k) == Some(key) {
                return Some(val);
            }
        }
    }
    None
}

fn get_text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get(v, key).and_then(cbor::as_text)
}

fn get_bool(v: &Value, key: &str) -> Result<bool, TunnelError> {
    get(v, key)
        .and_then(cbor::as_bool)
        .ok_or(TunnelError::FrameInvalid)
}

fn get_u8(v: &Value, key: &str) -> Result<u8, TunnelError> {
    get(v, key)
        .and_then(cbor::as_i64)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or(TunnelError::FrameInvalid)
}

fn get_u16(v: &Value, key: &str) -> Result<u16, TunnelError> {
    get(v, key)
        .and_then(cbor::as_i64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(TunnelError::FrameInvalid)
}

fn get_u32(v: &Value, key: &str) -> Result<u32, TunnelError> {
    get(v, key)
        .and_then(cbor::as_i64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(TunnelError::FrameInvalid)
}

fn get_u64(v: &Value, key: &str) -> Result<u64, TunnelError> {
    get(v, key)
        .and_then(|val| match val {
            Value::Integer(i) => u64::try_from(*i)
                .ok()
                .or_else(|| i64::try_from(*i).ok().and_then(|n| u64::try_from(n).ok())),
            _ => None,
        })
        .ok_or(TunnelError::FrameInvalid)
}

fn get_arr<const N: usize>(v: &Value, key: &str) -> Result<[u8; N], TunnelError> {
    let b = get(v, key)
        .and_then(cbor::as_bytes)
        .ok_or(TunnelError::FrameInvalid)?;
    if b.len() != N {
        return Err(TunnelError::FrameInvalid);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(b);
    Ok(out)
}

fn get_opt_arr<const N: usize>(v: &Value, key: &str) -> Result<Option<[u8; N]>, TunnelError> {
    match get(v, key) {
        None => Ok(None),
        Some(_) => get_arr::<N>(v, key).map(Some),
    }
}

fn get_arr32(v: &Value, key: &str) -> Result<[u8; 32], TunnelError> {
    get_arr::<32>(v, key)
}

fn get_arr16(v: &Value, key: &str) -> Result<[u8; 16], TunnelError> {
    get_arr::<16>(v, key)
}

fn get_arr8(v: &Value, key: &str) -> Result<[u8; 8], TunnelError> {
    get_arr::<8>(v, key)
}

fn get_opt_arr32(v: &Value, key: &str) -> Result<Option<[u8; 32]>, TunnelError> {
    get_opt_arr::<32>(v, key)
}
