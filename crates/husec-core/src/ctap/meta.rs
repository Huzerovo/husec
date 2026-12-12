//! CTAP 请求的"最小元数据"提取。
//!
//! INV-2 / PROTOCOL.md §7.1：A 侧只允许读取命令字节、`rp.id`、`allowList[].id`，
//! 用于路由与上下文绑定；**不得**修改 payload 任何字节，也不得据此伪造错误响应。

use crate::crypto::sha256;
use crate::ctap::cbor::{self, Value};
use crate::ctap::status::cmd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    MakeCredential,
    GetAssertion,
    GetInfo,
    ClientPin,
    Reset,
    Unsupported(u8),
}

impl Operation {
    pub fn from_cmd(c: u8) -> Self {
        match c {
            cmd::MAKE_CREDENTIAL => Operation::MakeCredential,
            cmd::GET_ASSERTION => Operation::GetAssertion,
            cmd::GET_INFO => Operation::GetInfo,
            cmd::CLIENT_PIN => Operation::ClientPin,
            cmd::RESET => Operation::Reset,
            other => Operation::Unsupported(other),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Operation::MakeCredential => "makeCredential",
            Operation::GetAssertion => "getAssertion",
            Operation::GetInfo => "getInfo",
            Operation::ClientPin => "clientPIN",
            Operation::Reset => "reset",
            Operation::Unsupported(c) => cmd::name(*c),
        }
    }

    /// 语义上是否涉及用户在场的签名操作。
    pub fn is_signature_op(&self) -> bool {
        matches!(self, Operation::MakeCredential | Operation::GetAssertion)
    }
}

#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub cmd: u8,
    pub operation: Operation,
    pub rp_id: Option<String>,
    /// 仅当 allowList 恰好包含一个条目时填充（用于上下文绑定）。
    pub credential_id: Option<Vec<u8>>,
    pub allow_list_len: usize,
    pub uv_required: bool,
    pub up_required: bool,
    pub requires_resident_key: bool,
    /// CBOR 是否可解析（不可解析时 A 仍应原样转发）。
    pub parsed: bool,
}

impl Default for Operation {
    fn default() -> Self {
        Operation::Unsupported(0)
    }
}

impl RequestMeta {
    pub fn rp_id_hash(&self) -> Option<[u8; 32]> {
        self.rp_id.as_ref().map(|rp| sha256(rp.as_bytes()))
    }

    pub fn credential_id_hash(&self) -> Option<[u8; 32]> {
        self.credential_id.as_ref().map(|id| sha256(id))
    }
}

/// A 侧宽松解析：永不返回错误。无法解析时 `parsed = false`，上下文留空。
pub fn parse_lossy(raw: &[u8]) -> RequestMeta {
    let cmd = raw.first().copied().unwrap_or(0);
    let operation = Operation::from_cmd(cmd);
    let mut meta = RequestMeta {
        cmd,
        operation,
        ..Default::default()
    };

    let Some(body) = raw.get(1..) else {
        return meta;
    };
    let Ok(v) = cbor::decode(body) else {
        return meta;
    };
    meta.parsed = true;

    match operation {
        Operation::MakeCredential => {
            meta.rp_id = cbor::map_get(&v, 2)
                .and_then(|rp| cbor::get_text_key(rp, "id"))
                .map(|s| s.to_string());
            meta.uv_required = options_flag(&v, "uv").unwrap_or(false);
            meta.up_required = options_flag(&v, "up").unwrap_or(true);
            meta.requires_resident_key = options_flag(&v, "rk").unwrap_or(false);
            if let Some(exclude) = cbor::map_get(&v, 5).and_then(cbor::as_array) {
                meta.allow_list_len = exclude.len();
            }
        }
        Operation::GetAssertion => {
            meta.rp_id = cbor::get_text(&v, 1).map(|s| s.to_string());
            meta.uv_required = options_flag(&v, "uv").unwrap_or(false);
            meta.up_required = options_flag(&v, "up").unwrap_or(true);
            if let Some(list) = cbor::map_get(&v, 3).and_then(cbor::as_array) {
                meta.allow_list_len = list.len();
                if list.len() == 1 {
                    meta.credential_id = cred_id_of(&list[0]);
                }
            }
        }
        _ => {}
    }
    meta
}

/// B 侧严格解析：CBOR 非法返回状态码。
pub fn parse_strict(raw: &[u8]) -> Result<RequestMeta, u8> {
    let cmd = raw
        .first()
        .copied()
        .ok_or(crate::ctap::status::CTAP2_ERR_INVALID_CBOR)?;
    let operation = Operation::from_cmd(cmd);
    let body = raw.get(1..).unwrap_or(&[]);
    if body.is_empty() {
        return Ok(RequestMeta {
            cmd,
            operation,
            parsed: false,
            ..Default::default()
        });
    }
    let v = cbor::decode_canonical(body)?;
    let mut meta = RequestMeta {
        cmd,
        operation,
        parsed: true,
        ..Default::default()
    };
    match operation {
        Operation::MakeCredential => {
            meta.rp_id = cbor::map_get(&v, 2)
                .and_then(|rp| cbor::get_text_key(rp, "id"))
                .map(|s| s.to_string());
            meta.uv_required = options_flag(&v, "uv").unwrap_or(false);
            meta.up_required = options_flag(&v, "up").unwrap_or(true);
            meta.requires_resident_key = options_flag(&v, "rk").unwrap_or(false);
            if let Some(exclude) = cbor::map_get(&v, 5).and_then(cbor::as_array) {
                meta.allow_list_len = exclude.len();
            }
        }
        Operation::GetAssertion => {
            meta.rp_id = cbor::get_text(&v, 1).map(|s| s.to_string());
            meta.uv_required = options_flag(&v, "uv").unwrap_or(false);
            meta.up_required = options_flag(&v, "up").unwrap_or(true);
            if let Some(list) = cbor::map_get(&v, 3).and_then(cbor::as_array) {
                meta.allow_list_len = list.len();
                if list.len() == 1 {
                    meta.credential_id = cred_id_of(&list[0]);
                }
            }
        }
        _ => {}
    }
    Ok(meta)
}

fn options_flag(v: &Value, name: &str) -> Option<bool> {
    let opts = cbor::map_get(v, 7)?;
    if let Value::Map(entries) = opts {
        for (k, val) in entries {
            if cbor::as_text(k) == Some(name) {
                return cbor::as_bool(val);
            }
        }
    }
    None
}

fn cred_id_of(entry: &Value) -> Option<Vec<u8>> {
    cbor::get_bytes_key(entry, "id").map(|b| b.to_vec())
}
