//! 凭据与 PIN 的持久化。

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::authn::pin::{PinRecord, PinStore};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub cred_id: Vec<u8>,
    pub rp_id: String,
    pub user_id: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub created_at: u64,
    pub sign_count: u32,
    pub discoverable: bool,
    pub alg: i64,
    pub cose_public_key: Vec<u8>,
}

/// 凭据索引与凭据本体（不含私钥）。
pub trait CredentialStore: Send + Sync {
    fn put(&self, cred: &Credential) -> Result<(), String>;
    fn get(&self, cred_id: &[u8]) -> Result<Option<Credential>, String>;
    fn find_by_rp(&self, rp_id: &str) -> Result<Vec<Credential>, String>;
    fn update_counter(&self, cred_id: &[u8], counter: u32) -> Result<(), String>;
    fn delete(&self, cred_id: &[u8]) -> Result<(), String>;
    fn delete_all(&self) -> Result<(), String>;
    fn count(&self) -> Result<usize, String>;
}

pub struct AuthnDb {
    conn: Arc<Mutex<Connection>>,
}

impl AuthnDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建数据库目录失败: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("打开数据库失败: {e}"))?;
        Self::init(conn)
    }

    pub fn in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("打开内存数据库失败: {e}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS credentials (
                cred_id          BLOB PRIMARY KEY,
                rp_id            TEXT NOT NULL,
                user_id          BLOB NOT NULL,
                user_name        TEXT,
                user_display_name TEXT,
                created_at       INTEGER NOT NULL,
                sign_count       INTEGER NOT NULL,
                discoverable     INTEGER NOT NULL,
                alg              INTEGER NOT NULL,
                cose_public_key  BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_credentials_rp ON credentials(rp_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS pin (
                id         INTEGER PRIMARY KEY CHECK (id = 1),
                pin_hash   BLOB NOT NULL,
                retries    INTEGER NOT NULL,
                uv_retries INTEGER NOT NULL
            );
            "#,
        )
        .map_err(|e| format!("初始化数据库失败: {e}"))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn credentials(&self) -> SqliteCredentialStore {
        SqliteCredentialStore {
            conn: self.conn.clone(),
        }
    }

    pub fn pins(&self) -> SqlitePinStore {
        SqlitePinStore {
            conn: self.conn.clone(),
        }
    }
}

pub struct SqliteCredentialStore {
    conn: Arc<Mutex<Connection>>,
}

impl CredentialStore for SqliteCredentialStore {
    fn put(&self, cred: &Credential) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO credentials
             (cred_id, rp_id, user_id, user_name, user_display_name, created_at,
              sign_count, discoverable, alg, cose_public_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                cred.cred_id,
                cred.rp_id,
                cred.user_id,
                cred.user_name,
                cred.user_display_name,
                cred.created_at as i64,
                cred.sign_count as i64,
                cred.discoverable as i64,
                cred.alg,
                cred.cose_public_key,
            ],
        )
        .map_err(|e| format!("写入凭据失败: {e}"))?;
        Ok(())
    }

    fn get(&self, cred_id: &[u8]) -> Result<Option<Credential>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.query_row(
            "SELECT cred_id, rp_id, user_id, user_name, user_display_name, created_at,
                    sign_count, discoverable, alg, cose_public_key
             FROM credentials WHERE cred_id = ?1",
            params![cred_id],
            row_to_cred,
        )
        .optional()
        .map_err(|e| format!("读取凭据失败: {e}"))
    }

    fn find_by_rp(&self, rp_id: &str) -> Result<Vec<Credential>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT cred_id, rp_id, user_id, user_name, user_display_name, created_at,
                        sign_count, discoverable, alg, cose_public_key
                 FROM credentials WHERE rp_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(|e| format!("准备查询失败: {e}"))?;
        let rows = stmt
            .query_map(params![rp_id], row_to_cred)
            .map_err(|e| format!("查询凭据失败: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("读取行失败: {e}"))?);
        }
        Ok(out)
    }

    fn update_counter(&self, cred_id: &[u8], counter: u32) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "UPDATE credentials SET sign_count = ?2 WHERE cred_id = ?1",
            params![cred_id, counter as i64],
        )
        .map_err(|e| format!("更新计数器失败: {e}"))?;
        Ok(())
    }

    fn delete(&self, cred_id: &[u8]) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "DELETE FROM credentials WHERE cred_id = ?1",
            params![cred_id],
        )
        .map_err(|e| format!("删除凭据失败: {e}"))?;
        Ok(())
    }

    fn delete_all(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute("DELETE FROM credentials", [])
            .map_err(|e| format!("清空凭据失败: {e}"))?;
        Ok(())
    }

    fn count(&self) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
            .map_err(|e| format!("统计凭据失败: {e}"))?;
        Ok(n as usize)
    }
}

fn row_to_cred(row: &rusqlite::Row<'_>) -> rusqlite::Result<Credential> {
    Ok(Credential {
        cred_id: row.get(0)?,
        rp_id: row.get(1)?,
        user_id: row.get(2)?,
        user_name: row.get(3)?,
        user_display_name: row.get(4)?,
        created_at: row.get::<_, i64>(5)? as u64,
        sign_count: row.get::<_, i64>(6)? as u32,
        discoverable: row.get::<_, i64>(7)? != 0,
        alg: row.get(8)?,
        cose_public_key: row.get(9)?,
    })
}

pub struct SqlitePinStore {
    conn: Arc<Mutex<Connection>>,
}

impl PinStore for SqlitePinStore {
    fn load(&self) -> Result<Option<PinRecord>, String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.query_row(
            "SELECT pin_hash, retries, uv_retries FROM pin WHERE id = 1",
            [],
            |row| {
                Ok(PinRecord {
                    pin_hash: row.get(0)?,
                    retries: row.get::<_, i64>(1)? as u8,
                    uv_retries: row.get::<_, i64>(2)? as u8,
                })
            },
        )
        .optional()
        .map_err(|e| format!("读取 PIN 失败: {e}"))
    }

    fn save(&self, rec: &PinRecord) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO pin (id, pin_hash, retries, uv_retries) VALUES (1, ?1, ?2, ?3)",
            params![rec.pin_hash, rec.retries as i64, rec.uv_retries as i64],
        )
        .map_err(|e| format!("写入 PIN 失败: {e}"))?;
        Ok(())
    }

    fn clear(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "数据库锁中毒".to_string())?;
        conn.execute("DELETE FROM pin", [])
            .map_err(|e| format!("清除 PIN 失败: {e}"))?;
        Ok(())
    }
}
