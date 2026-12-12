//! 凭据密钥存储抽象。
//!
//! 三个实现：
//! - [`SoftwareKeyStore`]：Linux 上的平台绑定封装文件（AES-256-GCM + 机器绑定密钥）。
//! - `husecd::backends::sw::TpmKeyStore`：TPM2 ESAPI，签名在 TPM 内完成。
//! - Android：Kotlin 通过 UniFFI 实现 [`CredentialKeyStore`]，密钥在 Keystore/TEE 内。
//!
//! 引擎只持有 `cred_id` 与公钥，**任何路径都拿不到明文私钥**。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// COSE_Key（仅 ES256）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey {
    pub alg: i64,
    pub crv: i64,
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

impl CoseKey {
    pub fn es256(x: Vec<u8>, y: Vec<u8>) -> Self {
        Self {
            alg: -7,
            crv: 1,
            x,
            y,
        }
    }

    /// COSE_Key 作为 CBOR map 值（getKeyAgreement 响应需要真正的 map）。
    pub fn to_value(&self) -> crate::ctap::cbor::Value {
        use crate::ctap::cbor::{bytes, imap, integer};
        imap(vec![
            (1, integer(2i64)),          // kty: EC2
            (3, integer(self.alg)),      // alg
            (-1, integer(self.crv)),     // crv: P-256
            (-2, bytes(self.x.clone())), // x
            (-3, bytes(self.y.clone())), // y
        ])
    }

    /// 编码为 COSE_Key 的 CBOR map 字节串。
    pub fn to_cbor(&self) -> Vec<u8> {
        crate::ctap::cbor::encode_canonical(&self.to_value())
    }

    pub fn from_verifying_key(vk: &VerifyingKey) -> Self {
        let point = vk.to_encoded_point(false);
        Self::es256(
            point.x().expect("非压缩点含 x").to_vec(),
            point.y().expect("非压缩点含 y").to_vec(),
        )
    }
}

/// 凭据密钥操作。实现者必须保证私钥不出安全边界。
pub trait CredentialKeyStore: Send + Sync {
    /// 为指定凭据生成 ES256 密钥对，返回公钥。
    fn generate(&self, cred_id: &[u8]) -> Result<CoseKey, String>;
    /// 对消息签名，返回 ASN.1 DER 编码的 ECDSA 签名。
    ///
    /// `require_uv = true` 时实现者必须完成本地用户验证（如 Android 生物识别）。
    fn sign(&self, cred_id: &[u8], message: &[u8], require_uv: bool) -> Result<Vec<u8>, String>;
    fn delete(&self, cred_id: &[u8]) -> Result<(), String>;
}

#[derive(Serialize, Deserialize)]
struct SealedKeyFile {
    alg: i64,
    #[serde(default)]
    uv_bound: bool,
    nonce_b64: String,
    ct_b64: String,
}

/// 平台绑定封装的文件密钥库。
///
/// 包装密钥 = HKDF-SHA256(IKM = machine-id, salt = 设备随机盐, info = 固定标签)。
/// 因此密钥文件复制到其他机器后无法解密（满足"平台绑定"要求）。
pub struct SoftwareKeyStore {
    dir: PathBuf,
    cipher: Aes256Gcm,
}

impl SoftwareKeyStore {
    /// `state_dir` 下使用 `keys/` 子目录；`secret_file` 存放设备随机盐。
    pub fn open(state_dir: &Path) -> Result<Self, String> {
        let dir = state_dir.join("keys");
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建密钥目录失败: {e}"))?;
        restrict_dir(&dir)?;

        let secret_path = state_dir.join("device-secret");
        let device_secret = match std::fs::read(&secret_path) {
            Ok(v) if v.len() == 32 => v,
            _ => {
                let mut s = vec![0u8; 32];
                OsRng.fill_bytes(&mut s);
                std::fs::write(&secret_path, &s).map_err(|e| format!("写入设备密钥失败: {e}"))?;
                restrict_file(&secret_path)?;
                s
            }
        };

        let machine_id = std::fs::read("/etc/machine-id")
            .map_err(|e| format!("读取 /etc/machine-id 失败（软件后端需要平台绑定）: {e}"))?;

        let hk = hkdf::Hkdf::<Sha256>::new(Some(&device_secret), &machine_id);
        let mut key = [0u8; 32];
        hk.expand(b"husec/1 soft key wrap", &mut key)
            .map_err(|_| "派生包装密钥失败".to_string())?;

        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化 AES-GCM 失败".to_string())?;
        key.zeroize();
        Ok(Self { dir, cipher })
    }

    fn path_for(&self, cred_id: &[u8]) -> PathBuf {
        self.dir.join(format!("{}.key", hex::encode(cred_id)))
    }

    fn load_signing_key(&self, cred_id: &[u8]) -> Result<SigningKey, String> {
        let raw =
            std::fs::read(self.path_for(cred_id)).map_err(|_| "凭据密钥不存在".to_string())?;
        let file: SealedKeyFile =
            serde_json::from_slice(&raw).map_err(|e| format!("密钥文件损坏: {e}"))?;
        let nonce = b64(&file.nonce_b64)?;
        let ct = b64(&file.ct_b64)?;
        let plain = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: cred_id,
                },
            )
            .map_err(|_| "密钥解封失败（可能已更换机器）".to_string())?;
        let sk = SigningKey::from_slice(&plain).map_err(|_| "私钥编码非法".to_string())?;
        Ok(sk)
    }
}

impl CredentialKeyStore for SoftwareKeyStore {
    fn generate(&self, cred_id: &[u8]) -> Result<CoseKey, String> {
        let sk = SigningKey::random(&mut OsRng);
        let vk = VerifyingKey::from(&sk);
        let secret = sk.to_bytes();
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &secret,
                    aad: cred_id,
                },
            )
            .map_err(|_| "封装私钥失败".to_string())?;
        let file = SealedKeyFile {
            alg: -7,
            uv_bound: false,
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ct_b64: base64::engine::general_purpose::STANDARD.encode(ct),
        };
        let path = self.path_for(cred_id);
        write_secret(
            &path,
            &serde_json::to_vec(&file).map_err(|e| e.to_string())?,
        )?;
        Ok(CoseKey::from_verifying_key(&vk))
    }

    fn sign(&self, cred_id: &[u8], message: &[u8], _require_uv: bool) -> Result<Vec<u8>, String> {
        let sk = self.load_signing_key(cred_id)?;
        let sig: Signature = sk.sign(message);
        Ok(sig.to_der().as_bytes().to_vec())
    }

    fn delete(&self, cred_id: &[u8]) -> Result<(), String> {
        let path = self.path_for(cred_id);
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("删除密钥失败: {e}")),
        }
    }
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("base64 解码失败: {e}"))
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("设置文件权限失败: {e}"))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("设置目录权限失败: {e}"))
}

#[cfg(not(unix))]
fn restrict_dir(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn write_secret(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("写入密钥失败: {e}"))?;
    restrict_file(&tmp)?;
    std::fs::rename(&tmp, path).map_err(|e| format!("落盘密钥失败: {e}"))?;
    Ok(())
}
