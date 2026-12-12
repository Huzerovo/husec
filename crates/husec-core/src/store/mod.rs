//! 应用级持久化：设置、配对、授权记忆。
//!
//! 审计日志单独以 JSONL 落盘（见 [`crate::audit`]），不进入本库。

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone)]
pub struct Pairing {
    pub peer_id: String,
    /// 对端证书 SPKI SHA-256（小写十六进制）。
    pub spki_sha256: String,
    pub label: String,
    pub created_at: u64,
    pub last_seen: u64,
    pub approval_default: String,
}

#[derive(Debug, Clone)]
pub struct RememberedApproval {
    pub peer_id: String,
    pub rp_id: String,
    pub granularity: String,
    pub expires_at: u64,
}

pub struct AppStore {
    conn: Arc<Mutex<Connection>>,
}

impl AppStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("打开数据库失败: {e}"))?;
        Self::init(conn)
    }

    pub fn in_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(|e| e.to_string())?)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pairings (
                peer_id          TEXT PRIMARY KEY,
                spki_sha256      TEXT NOT NULL,
                label            TEXT NOT NULL,
                created_at       INTEGER NOT NULL,
                last_seen        INTEGER NOT NULL,
                approval_default TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS remembered_approvals (
                peer_id     TEXT NOT NULL,
                rp_id       TEXT NOT NULL,
                granularity TEXT NOT NULL,
                expires_at  INTEGER NOT NULL,
                PRIMARY KEY (peer_id, rp_id)
            );
            "#,
        )
        .map_err(|e| format!("初始化数据库失败: {e}"))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )
        .map_err(|e| format!("写入设置失败: {e}"))?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("读取设置失败: {e}"))
    }

    pub fn upsert_pairing(&self, p: &Pairing) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO pairings
             (peer_id, spki_sha256, label, created_at, last_seen, approval_default)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                p.peer_id,
                p.spki_sha256,
                p.label,
                p.created_at as i64,
                p.last_seen as i64,
                p.approval_default
            ],
        )
        .map_err(|e| format!("写入配对失败: {e}"))?;
        Ok(())
    }

    pub fn get_pairing(&self, peer_id: &str) -> Result<Option<Pairing>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.query_row(
            "SELECT peer_id, spki_sha256, label, created_at, last_seen, approval_default
             FROM pairings WHERE peer_id = ?1",
            params![peer_id],
            row_to_pairing,
        )
        .optional()
        .map_err(|e| format!("读取配对失败: {e}"))
    }

    pub fn list_pairings(&self) -> Result<Vec<Pairing>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, spki_sha256, label, created_at, last_seen, approval_default
                 FROM pairings ORDER BY created_at ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], row_to_pairing)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn pairing_count(&self) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM pairings", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(n as usize)
    }

    pub fn revoke_pairing(&self, peer_id: &str) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        let n = conn
            .execute("DELETE FROM pairings WHERE peer_id = ?1", params![peer_id])
            .map_err(|e| format!("撤销配对失败: {e}"))?;
        conn.execute(
            "DELETE FROM remembered_approvals WHERE peer_id = ?1",
            params![peer_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn touch_pairing(&self, peer_id: &str, now: u64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "UPDATE pairings SET last_seen = ?2 WHERE peer_id = ?1",
            params![peer_id, now as i64],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn put_approval(&self, a: &RememberedApproval) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO remembered_approvals
             (peer_id, rp_id, granularity, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![a.peer_id, a.rp_id, a.granularity, a.expires_at as i64],
        )
        .map_err(|e| format!("写入授权失败: {e}"))?;
        Ok(())
    }

    pub fn get_approval(
        &self,
        peer_id: &str,
        rp_id: &str,
    ) -> Result<Option<RememberedApproval>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.query_row(
            "SELECT peer_id, rp_id, granularity, expires_at FROM remembered_approvals
             WHERE peer_id = ?1 AND rp_id = ?2",
            params![peer_id, rp_id],
            |row| {
                Ok(RememberedApproval {
                    peer_id: row.get(0)?,
                    rp_id: row.get(1)?,
                    granularity: row.get(2)?,
                    expires_at: row.get::<_, i64>(3)? as u64,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn clear_approvals(&self, peer_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "DELETE FROM remembered_approvals WHERE peer_id = ?1",
            params![peer_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn row_to_pairing(row: &rusqlite::Row<'_>) -> rusqlite::Result<Pairing> {
    Ok(Pairing {
        peer_id: row.get(0)?,
        spki_sha256: row.get(1)?,
        label: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64,
        last_seen: row.get::<_, i64>(4)? as u64,
        approval_default: row.get(5)?,
    })
}
