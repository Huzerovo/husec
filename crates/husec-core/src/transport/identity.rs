//! 身份证书：P-256 自签证书的生成、持久化与指纹。

use std::path::Path;

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::crypto::spki_sha256;

#[derive(Clone)]
pub struct Identity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>, // PKCS#8
}

impl Identity {
    /// 从 PEM 文件加载；不存在则生成并以 0600 写入。
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            return Self::load_pem(path);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建身份目录失败: {e}"))?;
        }
        let identity = Self::generate("husec")?;
        identity.save_pem(path)?;
        Ok(identity)
    }

    pub fn generate(cn: &str) -> Result<Self, String> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("生成 P-256 密钥失败: {e}"))?;
        let mut params =
            CertificateParams::new(vec!["husec.invalid".to_string()]).map_err(|e| e.to_string())?;
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{cn}-device"));
        // 不写任何用户身份信息（PROTOCOL.md §2.2）
        let cert = params
            .self_signed(&key)
            .map_err(|e| format!("自签证书失败: {e}"))?;
        Ok(Self {
            cert_der: cert.der().to_vec(),
            key_der: key.serialize_der(),
        })
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], String> {
        spki_sha256(&self.cert_der)
    }

    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }

    pub fn save_pem(&self, path: &Path) -> Result<(), String> {
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n\
             -----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            wrap_b64(&base64_encode(&self.cert_der)),
            wrap_b64(&base64_encode(&self.key_der)),
        );
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, pem).map_err(|e| format!("写入身份文件失败: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, path).map_err(|e| format!("落盘身份文件失败: {e}"))
    }

    pub fn load_pem(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("读取身份文件失败: {e}"))?;
        let mut cert_b64 = String::new();
        let mut key_b64 = String::new();
        let mut section = 0u8;
        for line in raw.lines() {
            let line = line.trim();
            if line.starts_with("-----BEGIN CERTIFICATE") {
                section = 1;
                continue;
            }
            if line.starts_with("-----END CERTIFICATE") {
                section = 0;
                continue;
            }
            if line.starts_with("-----BEGIN PRIVATE KEY") {
                section = 2;
                continue;
            }
            if line.starts_with("-----END PRIVATE KEY") {
                section = 0;
                continue;
            }
            match section {
                1 => cert_b64.push_str(line),
                2 => key_b64.push_str(line),
                _ => {}
            }
        }
        let cert_der = base64_decode(&cert_b64)?;
        let key_der = base64_decode(&key_b64)?;
        if cert_der.is_empty() || key_der.is_empty() {
            return Err("身份文件缺少证书或私钥".into());
        }
        crate::crypto::cert_validity_ok(&cert_der)?;
        Ok(Self { cert_der, key_der })
    }

    /// 生成新身份（轮换 / 测试）。
    pub fn rotate(path: &Path, cn: &str) -> Result<Self, String> {
        let identity = Self::generate(cn)?;
        identity.save_pem(path)?;
        Ok(identity)
    }
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("身份文件 base64 解码失败: {e}"))
}

fn wrap_b64(s: &str) -> String {
    s.as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}
