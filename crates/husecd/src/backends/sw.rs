//! 本地软件后端：优先 TPM2（签名在 TPM 内完成），可选平台绑定封装文件。

use std::sync::Arc;

use husec_core::authn::{keystore::SoftwareKeyStore, store::AuthnDb, EngineConfig, SoftwareAuthenticator};

use husec_core::config::SoftwareConfig;

#[cfg(feature = "tpm")]
pub mod tpm;

/// 选择并构造软件后端引擎。
pub fn build_engine(
    cfg: EngineConfig,
    sw_cfg: &SoftwareConfig,
    db_path: &std::path::Path,
    state_dir: &std::path::Path,
) -> Result<Arc<SoftwareAuthenticator>, String> {
    let db = AuthnDb::open(db_path)?;
    let creds = Arc::new(db.credentials());
    let pins = Arc::new(db.pins());

    let keys: Arc<dyn husec_core::authn::keystore::CredentialKeyStore> = match sw_cfg.key_store.as_str()
    {
        "file" => {
            if !sw_cfg.allow_insecure_fallback {
                return Err(
                    "software.key_store=file 需要显式设置 allow_insecure_fallback: true（会降低安全等级）"
                        .into(),
                );
            }
            tracing::warn!("软件后端使用平台绑定封装文件（非 TPM），安全等级降低");
            Arc::new(SoftwareKeyStore::open(state_dir)?)
        }
        _ => {
            #[cfg(feature = "tpm")]
            {
                match tpm::TpmKeyStore::open(state_dir) {
                    Ok(k) => Arc::new(k),
                    Err(e) => {
                        if sw_cfg.allow_insecure_fallback {
                            tracing::warn!(error = %e, "TPM 不可用，回退到封装文件");
                            Arc::new(SoftwareKeyStore::open(state_dir)?)
                        } else {
                            return Err(format!(
                                "TPM 初始化失败：{e}。如需降级请显式配置 \
                                 device_a.software.allow_insecure_fallback: true"
                            ));
                        }
                    }
                }
            }
            #[cfg(not(feature = "tpm"))]
            {
                if !sw_cfg.allow_insecure_fallback {
                    return Err("二进制未启用 tpm 特性，需 allow_insecure_fallback: true".into());
                }
                Arc::new(SoftwareKeyStore::open(state_dir)?)
            }
        }
    };

    Ok(Arc::new(SoftwareAuthenticator::new(cfg, creds, keys, pins)))
}
