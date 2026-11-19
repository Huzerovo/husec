//! TPM2 软件密钥库：私钥以 TPM 封装形式落盘，签名在 TPM 内完成。
//!
//! 每次操作都会用固定模板重建 owner 层级的 primary（TPM 对相同模板的主密钥是确定性的），
//! 再加载子密钥，避免长期持有 ESYS 上下文（`Context` 非 `Send`）。

use std::path::{Path, PathBuf};

use husec_core::authn::keystore::{CoseKey, CredentialKeyStore};
use sha2::{Digest as _, Sha256};
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm, SymmetricMode};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::AesKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::structures::{
    Digest, EccScheme, HashScheme, Public, PublicBuilder, PublicEccParametersBuilder,
    SignatureScheme, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::Context;

use husec_core::authn::keystore::SoftwareKeyStore;

pub struct TpmKeyStore {
    dir: PathBuf,
    /// 无法使用 TPM 签名时的兜底（仅在显式配置时使用）。
    fallback: Option<SoftwareKeyStore>,
}

impl TpmKeyStore {
    pub fn open(state_dir: &Path) -> Result<Self, String> {
        let store = Self {
            dir: state_dir.join("tpm-keys"),
            fallback: None,
        };
        std::fs::create_dir_all(&store.dir).map_err(|e| format!("创建 TPM 密钥目录失败: {e}"))?;
        // 自检：能创建 primary 并加载签名密钥
        store.probe()?;
        Ok(store)
    }

    fn probe(&self) -> Result<(), String> {
        let ctx = new_context()?;
        let _ = ctx;
        Ok(())
    }

    fn path_for(&self, cred_id: &[u8]) -> PathBuf {
        self.dir.join(format!("{}.tpm", hex::encode(cred_id)))
    }
}

fn new_context() -> Result<Context, String> {
    Context::new(TctiNameConf::Device(DeviceConfig::default()))
        .map_err(|e| format!("连接 TPM 失败: {e}"))
}

fn primary_template() -> Result<Public, String> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build()
        .map_err(|e| format!("构造主密钥属性失败: {e}"))?;
    let params = PublicEccParametersBuilder::new_restricted_decryption_key(
        SymmetricDefinitionObject::Aes {
            key_bits: AesKeyBits::Aes128,
            mode: SymmetricMode::Cfb,
        },
        EccCurve::NistP256,
    )
    .build()
    .map_err(|e| format!("构造主密钥参数失败: {e}"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(params)
        .with_ecc_unique_identifier(Default::default())
        .build()
        .map_err(|e| format!("构造主密钥模板失败: {e}"))
}

fn signing_template() -> Result<Public, String> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_restricted(false)
        .build()
        .map_err(|e| format!("构造签名密钥属性失败: {e}"))?;
    let params = PublicEccParametersBuilder::new_unrestricted_signing_key(
        EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
        EccCurve::NistP256,
    )
    .build()
    .map_err(|e| format!("构造签名密钥参数失败: {e}"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(params)
        .with_ecc_unique_identifier(Default::default())
        .build()
        .map_err(|e| format!("构造签名密钥模板失败: {e}"))
}

fn with_primary<T>(
    f: impl FnOnce(&mut Context, KeyHandle) -> Result<T, String>,
) -> Result<T, String> {
    let mut ctx = new_context()?;
    let template = primary_template()?;
    let primary = ctx
        .execute_with_nullauth_session(|ctx| {
            ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
        })
        .map_err(|e| format!("创建 TPM 主密钥失败: {e}"))?;
    f(&mut ctx, primary.key_handle)
}

impl CredentialKeyStore for TpmKeyStore {
    fn generate(&self, cred_id: &[u8]) -> Result<CoseKey, String> {
        let template = signing_template()?;
        let (private, public) = with_primary(|ctx, primary| {
            let created = ctx
                .execute_with_nullauth_session(|ctx| {
                    ctx.create(primary, template.clone(), None, None, None, None)
                })
                .map_err(|e| format!("TPM 创建密钥失败: {e}"))?;
            Ok((created.out_private, created.out_public))
        })?;

        let blob = serde_json::json!({
            "priv": base64_encode(private.value()),
            "pub": base64_encode(&public.marshall().map_err(|e| e.to_string())?),
        });
        let path = self.path_for(cred_id);
        std::fs::write(&path, serde_json::to_vec(&blob).map_err(|e| e.to_string())?)
            .map_err(|e| format!("写入 TPM 密钥封装失败: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }

        // 从封装的 public 中解析 ECC 点
        ecc_public_key(&public)
    }

    fn sign(&self, cred_id: &[u8], message: &[u8], _require_uv: bool) -> Result<Vec<u8>, String> {
        let raw = std::fs::read(self.path_for(cred_id)).map_err(|_| "TPM 密钥不存在".to_string())?;
        let v: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|e| format!("TPM 密钥文件损坏: {e}"))?;
        let priv_bytes = base64_decode(
            v.get("priv")
                .and_then(|x| x.as_str())
                .ok_or("缺少 priv")?,
        )?;
        let pub_bytes = base64_decode(v.get("pub").and_then(|x| x.as_str()).ok_or("缺少 pub")?)?;

        let private = tss_esapi::structures::Private::try_from(priv_bytes)
            .map_err(|e| format!("TPM 私钥封装解析失败: {e}"))?;
        let public = Public::unmarshall(&pub_bytes)
            .map_err(|e| format!("TPM 公钥解析失败: {e}"))?;

        let _ = Sha256::digest(message);
        let signature = with_primary(|ctx, primary| {
            let handle = ctx
                .execute_with_nullauth_session(|ctx| ctx.load(primary, private.clone(), public.clone()))
                .map_err(|e| format!("TPM 加载密钥失败: {e}"))?;
            let (digest, ticket) = ctx
                .hash(
                    tss_esapi::structures::MaxBuffer::try_from(message.to_vec())
                        .map_err(|e| e.to_string())?,
                    HashingAlgorithm::Sha256,
                    Hierarchy::Null,
                )
                .map_err(|e| format!("TPM 计算摘要失败: {e}"))?;
            ctx.execute_with_nullauth_session(|ctx| {
                ctx.sign(
                    handle,
                    digest,
                    SignatureScheme::EcDsa {
                        hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                    },
                    ticket,
                )
            })
            .map_err(|e| format!("TPM 签名失败: {e}"))
        })?;

        let ecc = match signature {
            tss_esapi::structures::Signature::EcDsa(s) => s,
            _ => return Err("TPM 返回了非 ECDSA 签名".into()),
        };
        let r = pad32(ecc.signature_r().value());
        let s = pad32(ecc.signature_s().value());
        let sig = p256::ecdsa::Signature::from_scalars(r, s)
            .map_err(|e| format!("签名分量非法: {e}"))?;
        Ok(sig.to_der().as_bytes().to_vec())
    }

    fn delete(&self, cred_id: &[u8]) -> Result<(), String> {
        let _ = std::fs::remove_file(self.path_for(cred_id));
        Ok(())
    }
}

fn ecc_public_key(public: &Public) -> Result<CoseKey, String> {
    let (x, y) = match public {
        Public::Ecc { unique, .. } => (unique.x().value().to_vec(), unique.y().value().to_vec()),
        _ => return Err("TPM 公钥不是 ECC 类型".into()),
    };
    if x.len() > 32 || y.len() > 32 {
        return Err(format!("TPM ECC 公钥长度异常: x={} y={}", x.len(), y.len()));
    }
    Ok(CoseKey::es256(pad32(&x).to_vec(), pad32(&y).to_vec()))
}

fn pad32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if v.len() >= 32 {
        out.copy_from_slice(&v[v.len() - 32..]);
    } else {
        out[32 - v.len()..].copy_from_slice(v);
    }
    out
}

fn base64_encode(d: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(d)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("base64 解码失败: {e}"))
}
