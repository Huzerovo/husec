//! 审计日志。
//!
//! 字段固定，**不包含**任何载荷、签名、密钥、PIN 或生物特征（SR-006、INV-7）。
//! 类型层面就不存在可以写入这些内容的字段。

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;

use crate::util::now_unix;

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub ts: u64,
    /// `local->remote` / `remote->local` / `local`
    pub direction: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// 会话标识前 8 字节十六进制。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    pub operation: String,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_mode: Option<String>,
}

impl AuditEvent {
    pub fn new(direction: &str, operation: &str, result: &str) -> Self {
        Self {
            ts: now_unix(),
            direction: direction.to_string(),
            peer_id: None,
            session: None,
            rp_id: None,
            operation: operation.to_string(),
            result: result.to_string(),
            error_code: None,
            approval_mode: None,
        }
    }

    pub fn peer(mut self, peer: &str) -> Self {
        self.peer_id = Some(peer.to_string());
        self
    }

    pub fn session(mut self, session_id: &[u8]) -> Self {
        self.session = Some(crate::util::short_hex(session_id, 8));
        self
    }

    pub fn rp(mut self, rp: &str) -> Self {
        self.rp_id = Some(crate::util::trim_for_log(rp, 200));
        self
    }

    pub fn err(mut self, code: u16) -> Self {
        self.error_code = Some(code);
        self
    }

    pub fn approval(mut self, mode: &str) -> Self {
        self.approval_mode = Some(mode.to_string());
        self
    }
}

pub struct AuditLog {
    dir: PathBuf,
    max_bytes: u64,
    retention_days: u64,
    inner: Mutex<AuditInner>,
}

struct AuditInner {
    file: Option<File>,
    current_day: u64,
    written: u64,
}

impl AuditLog {
    pub fn open(dir: &Path, max_bytes: u64, retention_days: u64) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建审计目录失败: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            max_bytes: max_bytes.max(1024 * 1024),
            retention_days: retention_days.max(1),
            inner: Mutex::new(AuditInner {
                file: None,
                current_day: 0,
                written: 0,
            }),
        })
    }

    /// 无落盘（测试或只读模式）。
    pub fn disabled() -> Self {
        Self {
            dir: PathBuf::from("/nonexistent-husec-audit"),
            max_bytes: u64::MAX,
            retention_days: 0,
            inner: Mutex::new(AuditInner {
                file: None,
                current_day: 0,
                written: 0,
            }),
        }
    }

    pub fn write(&self, ev: &AuditEvent) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let day = ev.ts / 86_400;
        if guard.file.is_none() || guard.current_day != day || guard.written >= self.max_bytes {
            let path = self.path_for_day(day);
            match OpenOptions::new().create(true).append(true).open(&path) {
                Ok(f) => {
                    guard.written = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    guard.file = Some(f);
                    guard.current_day = day;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "打开审计文件失败");
                    return;
                }
            }
            self.rotate(day);
        }
        let Ok(line) = serde_json::to_string(ev) else {
            return;
        };
        if let Some(f) = guard.file.as_mut() {
            if writeln!(f, "{line}").is_ok() {
                guard.written += line.len() as u64 + 1;
            }
        }
    }

    fn path_for_day(&self, day: u64) -> PathBuf {
        self.dir.join(format!("audit-{day}.jsonl"))
    }

    /// 删除过期审计文件。
    fn rotate(&self, today: u64) {
        if self.retention_days == 0 {
            return;
        }
        let cutoff = today.saturating_sub(self.retention_days);
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(rest) = name.strip_prefix("audit-") else {
                continue;
            };
            let Some(day) = rest.strip_suffix(".jsonl") else {
                continue;
            };
            if let Ok(d) = day.parse::<u64>() {
                if d < cutoff {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}
