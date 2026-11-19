//! 密码学原语：HKDF-SHA512（会话绑定）、HKDF-SHA256（PIN 协议）、指纹计算。
//!
//! 设计要点见 `docs/PROTOCOL.md` §3.2、§4.3。

use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const SESSION_ID_LEN: usize = 16;
pub const AUTH_TAG_LEN: usize = 32;
pub const NONCE_LEN: usize = 32;

/// SHA-256。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// 常量时间比较。
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

fn hkdf512(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| "HKDF-SHA512 派生长度非法")
}

fn hkdf256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| "HKDF-SHA256 派生长度非法")
}

/// 由 TLS exporter 派生 `(session_id, auth_tag)`（PROTOCOL.md §3.2）。
///
/// `exporter` 的 context 已包含双方 nonce，故此处不再重复混入。
pub fn derive_session_binding(exporter: &[u8; 32]) -> ([u8; SESSION_ID_LEN], [u8; AUTH_TAG_LEN]) {
    let (_prk, hk) = Hkdf::<Sha512>::extract(Some(b"husec/1 session binding".as_slice()), exporter);

    let mut okm = [0u8; 32];
    hk.expand(b"husec/1 session id", &mut okm)
        .expect("HKDF 输出长度固定合法");
    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id.copy_from_slice(&okm[..SESSION_ID_LEN]);
    okm.zeroize();

    let mut auth_tag = [0u8; AUTH_TAG_LEN];
    hk.expand(b"husec/1 open auth", &mut auth_tag)
        .expect("HKDF 输出长度固定合法");

    (session_id, auth_tag)
}

/// 配对密钥：`HKDF-SHA256-Extract(salt = UTF8(6 位码), IKM = pair exporter)`。
pub fn derive_pair_key(pair_exporter: &[u8; 32], code: &str) -> [u8; 32] {
    let (prk, _hk) = Hkdf::<Sha256>::extract(Some(code.as_bytes()), pair_exporter);
    let mut key = [0u8; 32];
    key.copy_from_slice(&prk[..32]);
    key
}

/// 配对证明：`HMAC-SHA256(pair_key, side || fp_a || fp_b || a_nonce || b_nonce || code_id)`。
pub fn pairing_proof(
    pair_key: &[u8; 32],
    side: u8,
    fp_a: &[u8; 32],
    fp_b: &[u8; 32],
    a_nonce: &[u8; NONCE_LEN],
    b_nonce: &[u8; NONCE_LEN],
    code_id: &[u8; 8],
) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(pair_key).expect("HMAC 接受任意密钥长度");
    mac.update(&[side]);
    mac.update(fp_a);
    mac.update(fp_b);
    mac.update(a_nonce);
    mac.update(b_nonce);
    mac.update(code_id);
    mac.finalize().into_bytes().into()
}

/// CTAP2 pinUvAuthProtocol 2 的 HMAC 密钥派生。
pub fn pin_hmac_key(shared_secret: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf256(
        shared_secret,
        &[0u8; 32],
        b"CTAP2 HMAC key",
        &mut out,
    )
    .expect("长度合法");
    out
}

/// CTAP2 pinUvAuthProtocol 2 的 AES 密钥派生。
pub fn pin_aes_key(shared_secret: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf256(shared_secret, &[0u8; 32], b"CTAP2 AES key", &mut out).expect("长度合法");
    out
}

/// 按协议版本选择 HMAC 密钥（pv1：SHA-256(sharedSecret)；pv2：HKDF 派生）。
pub fn pin_hmac_key_for(proto: u8, shared_secret: &[u8]) -> [u8; 32] {
    if proto == 1 {
        sha256(shared_secret)
    } else {
        pin_hmac_key(shared_secret)
    }
}

/// 按协议版本选择 AES 密钥（pv1：SHA-256(sharedSecret)；pv2：HKDF 派生）。
pub fn pin_aes_key_for(proto: u8, shared_secret: &[u8]) -> [u8; 32] {
    if proto == 1 {
        sha256(shared_secret)
    } else {
        pin_aes_key(shared_secret)
    }
}

/// 兼容旧调用（默认 pv2）。
pub fn pin_auth(shared_secret: &[u8], msg: &[u8]) -> Vec<u8> {
    pin_auth_for(2, shared_secret, msg)
}

/// 按协议版本计算认证参数。
/// pv1：`LEFT(HMAC-SHA-256(key, msg), 16)`；pv2：完整 32 字节 HMAC。
pub fn pin_auth_for(proto: u8, shared_secret: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let key = pin_hmac_key_for(proto, shared_secret);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("长度合法");
    mac.update(msg);
    let tag = mac.finalize().into_bytes();
    if proto == 1 {
        tag[..16].to_vec()
    } else {
        tag.to_vec()
    }
}

/// 从 X.509 证书计算 SPKI SHA-256 指纹。
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("证书解析失败: {e}"))?;
    Ok(sha256(cert.tbs_certificate.subject_pki.raw))
}

/// 校验证书有效期（允许 ±300s 时钟偏差）。
pub fn cert_validity_ok(cert_der: &[u8]) -> Result<(), String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("证书解析失败: {e}"))?;
    let now = crate::util::now_unix() as i64;
    let skew = 300i64;
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if now + skew < not_before {
        return Err("证书尚未生效".into());
    }
    if now - skew > not_after {
        return Err("证书已过期".into());
    }
    Ok(())
}
