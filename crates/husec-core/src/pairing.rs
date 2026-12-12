//! 配对码与指纹工具（PROTOCOL.md §4）。

use rand::rngs::OsRng;
use rand::Rng;

use crate::util::now_unix;

pub const CODE_TTL_SECS: u64 = 30;
pub const PAIR_WINDOW_SECS: u64 = 120;

#[derive(Debug, Clone)]
pub struct PairingCode {
    pub code: String,
    pub code_id: [u8; 8],
    pub expires_at: u64,
}

impl PairingCode {
    pub fn generate(ttl_secs: u64, now: u64) -> Self {
        let mut rng = OsRng;
        let n: u32 = rng.gen_range(0..1_000_000);
        let mut code_id = [0u8; 8];
        rng.fill(&mut code_id);
        Self {
            code: format!("{n:06}"),
            code_id,
            expires_at: now + ttl_secs,
        }
    }

    pub fn new_default() -> Self {
        Self::generate(CODE_TTL_SECS, now_unix())
    }

    pub fn is_expired(&self) -> bool {
        now_unix() > self.expires_at
    }
}

/// 校验并规范化用户输入的 6 位码。
pub fn normalize_code(input: &str) -> Option<String> {
    let digits: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != 6 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(digits)
}

/// 解析固定指纹：支持 `base64:...`、`sha256:...` 与裸十六进制。
pub fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("base64:") {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(rest)
            .ok()?;
        return to_arr32(&raw);
    }
    let hex_part = s.strip_prefix("sha256:").unwrap_or(s);
    let raw = hex::decode(hex_part.replace(':', "")).ok()?;
    to_arr32(&raw)
}

fn to_arr32(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(raw);
    Some(out)
}

/// 便于人工核对的短指纹（前 8 字节，分组显示）。
pub fn short_fingerprint(fp: &[u8; 32]) -> String {
    let h = hex::encode(&fp[..8]);
    format!("{} {} {} {}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

pub fn full_fingerprint(fp: &[u8; 32]) -> String {
    hex::encode(fp)
}

/// B 侧配对窗口：同一时刻只允许一个 A 配对。
pub struct PairingWindow {
    inner: std::sync::Mutex<Option<PairingCode>>,
}

impl Default for PairingWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingWindow {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(None),
        }
    }

    /// 打开窗口并生成新码（旧码立即失效）。
    pub fn open(&self) -> PairingCode {
        let code = PairingCode::new_default();
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = Some(code.clone());
        code
    }

    pub fn close(&self) {
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn is_open(&self) -> bool {
        self.current().is_some()
    }

    /// 返回当前有效码；过期则自动关闭。
    pub fn current(&self) -> Option<PairingCode> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(c) if !c.is_expired() => Some(c.clone()),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    /// 校验用户输入的码（常量时间比较）。
    pub fn verify(&self, input: &str) -> bool {
        let Some(expect) = self.current() else {
            return false;
        };
        let Some(got) = normalize_code(input) else {
            return false;
        };
        crate::crypto::ct_eq(expect.code.as_bytes(), got.as_bytes())
    }
}
