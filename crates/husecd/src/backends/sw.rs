//! 本地软件后端：优先 TPM2（签名在 TPM 内完成），也可使用平台绑定封装文件。
//!
//! 文件后端是受支持的生产选项（用于无 TPM / 无物理密钥的设备）；
//! TPM 不可用时默认自动回退，并由上层要求用户显式确认。

use std::sync::Arc;

use husec_core::authn::keystore::{CredentialKeyStore, SoftwareKeyStore};
use husec_core::authn::store::AuthnDb;
use husec_core::authn::{EngineConfig, SoftwareAuthenticator};

use husec_core::config::SoftwareConfig;

#[cfg(feature = "tpm")]
pub mod tpm;

/// 实际生效的密钥库及是否发生了自动回退。
#[derive(Debug, Clone)]
pub struct KeyStoreSelection {
    /// `tpm` 或 `file`。
    pub effective: String,
    /// 是否由 TPM 自动回退到文件后端。
    pub fallback: bool,
}

fn selection(effective: &str, fallback: bool) -> KeyStoreSelection {
    KeyStoreSelection {
        effective: effective.to_string(),
        fallback,
    }
}

fn file_keystore(state_dir: &std::path::Path) -> Result<Arc<dyn CredentialKeyStore>, String> {
    Ok(Arc::new(SoftwareKeyStore::open(state_dir)?))
}

/// 选择并构造软件后端引擎。
pub fn build_engine(
    cfg: EngineConfig,
    sw_cfg: &SoftwareConfig,
    db_path: &std::path::Path,
    state_dir: &std::path::Path,
) -> Result<(Arc<SoftwareAuthenticator>, KeyStoreSelection), String> {
    let db = AuthnDb::open(db_path)?;
    let creds = Arc::new(db.credentials());
    let pins = Arc::new(db.pins());

    let (keys, key_store) = match sw_cfg.key_store.as_str() {
        "file" | "" => {
            // 显式选择文件后端：无需额外开关，但必须让运维知道安全等级。
            tracing::warn!(
                "软件后端使用平台绑定封装文件（非 TPM）；\
                 密钥目录复制到其他机器后无法解密，但不防御本机 root"
            );
            (file_keystore(state_dir)?, selection("file", false))
        }
        "tpm" => {
            #[cfg(feature = "tpm")]
            {
                match tpm::TpmKeyStore::open(state_dir) {
                    Ok(k) => (
                        Arc::new(k) as Arc<dyn CredentialKeyStore>,
                        selection("tpm", false),
                    ),
                    Err(e) => {
                        if sw_cfg.allow_insecure_fallback {
                            tracing::error!(
                                error = %e,
                                "TPM 不可用，已自动回退到文件后端；请运行 \
                                 `husecctl confirm-backend` 确认该降级"
                            );
                            (file_keystore(state_dir)?, selection("file", true))
                        } else {
                            return Err(format!(
                                "TPM 初始化失败：{e}。可改用 \
                                 software.key_store: \"file\"，\
                                 或启用 allow_insecure_fallback: true"
                            ));
                        }
                    }
                }
            }
            #[cfg(not(feature = "tpm"))]
            {
                if !sw_cfg.allow_insecure_fallback {
                    return Err("二进制未启用 tpm 特性，且 allow_insecure_fallback=false".into());
                }
                tracing::warn!("二进制未启用 tpm 特性，使用封装文件后端");
                (file_keystore(state_dir)?, selection("file", true))
            }
        }
        other => return Err(format!("未知 software.key_store 值: {other}")),
    };

    Ok((
        Arc::new(SoftwareAuthenticator::new(cfg, creds, keys, pins)),
        key_store,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "husec-sw-test-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// 需求：文件后端无需 `allow_insecure_fallback` 即可作为生产后端使用。
    #[test]
    fn file_backend_is_first_class() {
        let dir = temp_dir("file");
        let cfg = SoftwareConfig {
            key_store: "file".into(),
            allow_insecure_fallback: false,
        };
        let (engine, sel) =
            build_engine(EngineConfig::default(), &cfg, &dir.join("authn.db"), &dir)
                .expect("显式配置文件后端应成功");
        assert_eq!(sel.effective, "file");
        assert!(!sel.fallback);
        assert!(engine.config().rk_enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_fallback_is_reported() {
        let dir = temp_dir("fallback");
        let cfg = SoftwareConfig {
            key_store: "tpm".into(),
            allow_insecure_fallback: true,
        };
        // 无论本机是否有 TPM，都必须成功；没有 TPM 时必须标记为回退。
        let (_engine, sel) =
            build_engine(EngineConfig::default(), &cfg, &dir.join("authn.db"), &dir)
                .expect("启用自动回退后不应失败");
        if sel.effective == "file" {
            assert!(sel.fallback, "自动回退必须被标记");
        } else {
            assert_eq!(sel.effective, "tpm");
            assert!(!sel.fallback);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
