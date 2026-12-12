//! CTAP2 `authenticatorClientPIN`（仅 pinUvAuthProtocol 2）。
//!
//! 参考 CTAP 2.1 §6.5。实现子命令：
//! `getPINRetries`(0x01)、`getKeyAgreement`(0x02)、`setPIN`(0x03)、
//! `changePIN`(0x04)、`getPINToken`(0x05)、`getUVRetries`(0x07)、
//! `getPinUvAuthTokenUsingUvWithPermissions`(0x06)、
//! `getPinUvAuthTokenUsingPinWithPermissions`(0x09)。

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::authn::keystore::CoseKey;
use crate::crypto;
use crate::ctap::cbor::{self, bytes, imap, integer, Value};
use crate::ctap::status::*;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

pub const MAX_RETRIES: u8 = 8;
pub const MAX_UV_RETRIES: u8 = 3;
pub const PIN_MIN_LEN: usize = 4;
pub const PIN_MAX_LEN: usize = 63;
const TOKEN_TTL_SECS: u64 = 600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinRecord {
    pub pin_hash: Vec<u8>,
    pub retries: u8,
    pub uv_retries: u8,
}

impl PinRecord {
    pub fn new(pin_hash: Vec<u8>) -> Self {
        Self {
            pin_hash,
            retries: MAX_RETRIES,
            uv_retries: MAX_UV_RETRIES,
        }
    }
}

/// PIN 状态持久化。
pub trait PinStore: Send + Sync {
    fn load(&self) -> Result<Option<PinRecord>, String>;
    fn save(&self, rec: &PinRecord) -> Result<(), String>;
    fn clear(&self) -> Result<(), String>;
}

/// 内存实现（测试与无持久化场景）。
#[derive(Default)]
pub struct MemoryPinStore {
    inner: std::sync::Mutex<Option<PinRecord>>,
}

impl PinStore for MemoryPinStore {
    fn load(&self) -> Result<Option<PinRecord>, String> {
        Ok(self.inner.lock().unwrap().clone())
    }
    fn save(&self, rec: &PinRecord) -> Result<(), String> {
        *self.inner.lock().unwrap() = Some(rec.clone());
        Ok(())
    }
    fn clear(&self) -> Result<(), String> {
        *self.inner.lock().unwrap() = None;
        Ok(())
    }
}

pub struct PinProtocol2 {
    key_agreement: Option<p256::SecretKey>,
    token: Option<(Vec<u8>, u64)>,
    token_proto: u8,
    last_shared_secret: Option<Vec<u8>>,
    proto: u8,
}

impl Default for PinProtocol2 {
    fn default() -> Self {
        Self::new()
    }
}

impl PinProtocol2 {
    pub fn new() -> Self {
        Self {
            key_agreement: None,
            token: None,
            token_proto: 2,
            last_shared_secret: None,
            proto: 2,
        }
    }

    pub fn token(&self) -> Option<Vec<u8>> {
        match &self.token {
            Some((t, expiry)) if *expiry > crate::util::now_unix() => Some(t.clone()),
            _ => None,
        }
    }

    pub fn clear(&mut self) {
        self.key_agreement = None;
        self.token = None;
        self.last_shared_secret = None;
    }

    pub fn is_set(store: &dyn PinStore) -> bool {
        matches!(store.load(), Ok(Some(_)))
    }

    /// 处理 clientPIN 命令体，成功返回 CBOR map，失败返回 CTAP 状态码。
    pub fn handle(
        &mut self,
        store: &dyn PinStore,
        body: &Value,
        uv_granted: bool,
    ) -> Result<Vec<u8>, u8> {
        // CTAP2.1 §6.5.5：0x01=pinUvAuthProtocol，0x02=subCommand
        let sub = cbor::map_get(body, 2)
            .and_then(cbor::as_i64)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
        let proto = cbor::map_get(body, 1).and_then(cbor::as_i64).unwrap_or(2);
        // 兼容 pv1 与 pv2；getInfo 仅广告 pv2，但接受 pv1 以兼容旧客户端。
        if proto != 1 && proto != 2 {
            tracing::debug!(proto, "不支持的 pinUvAuthProtocol");
            return Err(CTAP1_ERR_INVALID_PARAMETER);
        }
        self.proto = proto as u8;
        tracing::debug!(sub, proto, "clientPIN 子命令");

        match sub {
            0x01 => self.get_retries(store),
            0x02 => self.get_key_agreement(),
            0x03 => self.set_pin(store, body),
            0x04 => self.change_pin(store, body),
            0x05 => self.get_token(store, body),
            0x06 => {
                if !uv_granted {
                    return Err(CTAP2_ERR_UV_BLOCKED);
                }
                self.issue_token(store)
            }
            0x07 => self.get_uv_retries(store),
            0x09 => self.get_token(store, body),
            _ => Err(CTAP1_ERR_INVALID_COMMAND),
        }
    }

    fn get_retries(&self, store: &dyn PinStore) -> Result<Vec<u8>, u8> {
        let rec = store.load().map_err(|_| CTAP1_ERR_OTHER)?;
        let (retries, uv_retries) = match rec {
            Some(r) => (r.retries, r.uv_retries),
            None => (MAX_RETRIES, MAX_UV_RETRIES),
        };
        Ok(cbor::encode_canonical(&imap(vec![
            (3, integer(retries as i64)),
            (4, integer(uv_retries as i64)),
        ])))
    }

    fn get_uv_retries(&self, store: &dyn PinStore) -> Result<Vec<u8>, u8> {
        let rec = store.load().map_err(|_| CTAP1_ERR_OTHER)?;
        let uv = rec.map(|r| r.uv_retries).unwrap_or(MAX_UV_RETRIES);
        Ok(cbor::encode_canonical(&imap(vec![(3, integer(uv as i64))])))
    }

    fn get_key_agreement(&mut self) -> Result<Vec<u8>, u8> {
        let sk = p256::SecretKey::random(&mut OsRng);
        let pk = sk.public_key();
        let point = pk.to_encoded_point(false);
        let cose = CoseKey::es256(
            point.x().expect("x").to_vec(),
            point.y().expect("y").to_vec(),
        );
        self.key_agreement = Some(sk);
        Ok(cbor::encode_canonical(&imap(vec![(1, cose.to_value())])))
    }

    fn establish_shared_secret(&mut self, body: &Value) -> Result<Vec<u8>, u8> {
        let ours = self
            .key_agreement
            .as_ref()
            .ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
        let peer_cose = cbor::map_get(body, 3).ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
        let x = cbor::map_get(peer_cose, -2)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_INVALID_CBOR)?;
        let y = cbor::map_get(peer_cose, -3)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_INVALID_CBOR)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(CTAP2_ERR_INVALID_CBOR);
        }
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(x);
        sec1.extend_from_slice(y);
        let peer = PublicKey::from_sec1_bytes(&sec1).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
        let shared = p256::ecdh::diffie_hellman(ours.to_nonzero_scalar(), peer.as_affine());
        let secret = shared.raw_secret_bytes().to_vec();
        self.last_shared_secret = Some(secret.clone());
        Ok(secret)
    }

    fn set_pin(&mut self, store: &dyn PinStore, body: &Value) -> Result<Vec<u8>, u8> {
        if matches!(store.load(), Ok(Some(_))) {
            return Err(CTAP2_ERR_PIN_AUTH_INVALID);
        }
        let shared = self.establish_shared_secret(body)?;
        let new_pin_enc = cbor::map_get(body, 5)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?
            .to_vec();
        let pin_auth = cbor::map_get(body, 4)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
        verify_pin_auth(self.proto, &shared, pin_auth, &new_pin_enc)?;

        let padded = decrypt_pin(self.proto, &shared, &new_pin_enc)?;
        let pin = padded_pin_to_str(&padded).inspect_err(|&c| {
            tracing::debug!(code = c, "PIN 策略校验失败");
        })?;
        let rec = PinRecord::new(pin_hash(&pin));
        store.save(&rec).map_err(|_| CTAP1_ERR_OTHER)?;
        self.key_agreement = None;
        Ok(cbor::encode_canonical(&imap(vec![])))
    }

    fn change_pin(&mut self, store: &dyn PinStore, body: &Value) -> Result<Vec<u8>, u8> {
        let mut rec = store
            .load()
            .map_err(|_| CTAP1_ERR_OTHER)?
            .ok_or(CTAP2_ERR_PIN_NOT_SET)?;
        let shared = self.establish_shared_secret(body)?;
        let new_pin_enc = cbor::map_get(body, 5)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?
            .to_vec();
        let pin_hash_enc = cbor::map_get(body, 6)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?
            .to_vec();
        let pin_auth = cbor::map_get(body, 4)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?;

        let mut msg = new_pin_enc.clone();
        msg.extend_from_slice(&pin_hash_enc);
        verify_pin_auth(self.proto, &shared, pin_auth, &msg)?;

        let provided_full = decrypt_block(self.proto, &shared, &pin_hash_enc)?;
        // pinHashEnc 的明文是 pinHash(16) || 0^16
        let provided_hash = provided_full.get(..16).ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
        if !crypto::ct_eq(provided_hash, &rec.pin_hash) {
            rec.retries = rec.retries.saturating_sub(1);
            store.save(&rec).map_err(|_| CTAP1_ERR_OTHER)?;
            return Err(if rec.retries == 0 {
                CTAP2_ERR_PIN_BLOCKED
            } else {
                CTAP2_ERR_PIN_INVALID
            });
        }
        let padded = decrypt_pin(self.proto, &shared, &new_pin_enc)?;
        let pin = padded_pin_to_str(&padded)?;
        rec.pin_hash = pin_hash(&pin);
        rec.retries = MAX_RETRIES;
        store.save(&rec).map_err(|_| CTAP1_ERR_OTHER)?;
        self.key_agreement = None;
        Ok(cbor::encode_canonical(&imap(vec![])))
    }

    fn get_token(&mut self, store: &dyn PinStore, body: &Value) -> Result<Vec<u8>, u8> {
        let mut rec = store
            .load()
            .map_err(|_| CTAP1_ERR_OTHER)?
            .ok_or(CTAP2_ERR_PIN_NOT_SET)?;
        if rec.retries == 0 {
            return Err(CTAP2_ERR_PIN_BLOCKED);
        }
        let shared = self.establish_shared_secret(body)?;
        let pin_hash_enc = cbor::map_get(body, 6)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?
            .to_vec();
        let pin_auth = cbor::map_get(body, 4)
            .and_then(cbor::as_bytes)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?;
        verify_pin_auth(self.proto, &shared, pin_auth, &pin_hash_enc)?;

        let provided_full = decrypt_block(self.proto, &shared, &pin_hash_enc)?;
        // pinHashEnc 的明文是 pinHash(16) || 0^16
        let provided_hash = provided_full.get(..16).ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
        if !crypto::ct_eq(provided_hash, &rec.pin_hash) {
            rec.retries = rec.retries.saturating_sub(1);
            store.save(&rec).map_err(|_| CTAP1_ERR_OTHER)?;
            return Err(if rec.retries == 0 {
                CTAP2_ERR_PIN_BLOCKED
            } else {
                CTAP2_ERR_PIN_INVALID
            });
        }
        rec.retries = MAX_RETRIES;
        store.save(&rec).map_err(|_| CTAP1_ERR_OTHER)?;
        self.issue_token_with(&shared)
    }

    fn issue_token(&mut self, _store: &dyn PinStore) -> Result<Vec<u8>, u8> {
        let shared = self
            .last_shared_secret
            .clone()
            .ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
        self.issue_token_with(&shared)
    }

    fn issue_token_with(&mut self, shared: &[u8]) -> Result<Vec<u8>, u8> {
        let mut token = vec![0u8; 32];
        OsRng.fill_bytes(&mut token);
        let enc = aes_encrypt(
            self.proto,
            &crypto::pin_aes_key_for(self.proto, shared),
            &token,
        );
        self.token = Some((token, crate::util::now_unix() + TOKEN_TTL_SECS));
        self.token_proto = self.proto;
        self.key_agreement = None;
        Ok(cbor::encode_canonical(&imap(vec![(2, bytes(enc))])))
    }

    /// 校验本次请求自带的 pinUvAuthParam（针对 clientDataHash）。
    pub fn verify_token_auth(&self, store: &dyn PinStore, pin_auth: &[u8], msg: &[u8]) -> bool {
        let Some(token) = self.token() else {
            return false;
        };
        let _ = store;
        let expected = crypto::pin_auth_for(self.token_proto, &token, msg);
        pin_auth.len() == expected.len() && crypto::ct_eq(&expected, pin_auth)
    }
}

/// 计算 PIN 哈希：`LEFT(SHA-256(64 字节零填充 PIN), 16)`。
pub fn pin_hash_of_str(pin: &str) -> Vec<u8> {
    let mut padded = [0u8; 64];
    let bytes = pin.as_bytes();
    let n = bytes.len().min(63);
    padded[..n].copy_from_slice(&bytes[..n]);
    pin_hash(&padded)
}

fn pin_hash(pin: &[u8; 64]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(pin);
    h.finalize()[..16].to_vec()
}

fn padded_pin_to_str(padded: &[u8]) -> Result<[u8; 64], u8> {
    if padded.len() != 64 {
        return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
    }
    let end = padded
        .iter()
        .rposition(|b| *b != 0)
        .map(|p| p + 1)
        .unwrap_or(0);
    if !(PIN_MIN_LEN..=PIN_MAX_LEN).contains(&end) {
        return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
    }
    if std::str::from_utf8(&padded[..end]).is_err() {
        return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
    }
    let mut out = [0u8; 64];
    out[..end].copy_from_slice(&padded[..end]);
    Ok(out)
}

fn verify_pin_auth(proto: u8, shared: &[u8], pin_auth: &[u8], msg: &[u8]) -> Result<(), u8> {
    let expected = crypto::pin_auth_for(proto, shared, msg);
    if pin_auth.len() != expected.len() || !crypto::ct_eq(&expected, pin_auth) {
        return Err(CTAP2_ERR_PIN_AUTH_INVALID);
    }
    Ok(())
}

fn decrypt_pin(proto: u8, shared: &[u8], enc: &[u8]) -> Result<Vec<u8>, u8> {
    let padded = decrypt_block(proto, shared, enc)?;
    if padded.len() != 64 {
        return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
    }
    Ok(padded)
}

fn decrypt_block(proto: u8, shared: &[u8], enc: &[u8]) -> Result<Vec<u8>, u8> {
    let key = crypto::pin_aes_key_for(proto, shared);
    // pv2 的密文前置 16 字节随机 IV；pv1 固定 IV=0。
    let (iv, body): ([u8; 16], &[u8]) = if proto == 2 {
        if enc.len() < 32 || !(enc.len() - 16).is_multiple_of(16) {
            return Err(CTAP1_ERR_INVALID_LENGTH);
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&enc[..16]);
        (iv, &enc[16..])
    } else {
        if enc.is_empty() || !enc.len().is_multiple_of(16) {
            return Err(CTAP1_ERR_INVALID_LENGTH);
        }
        ([0u8; 16], enc)
    };
    let mut buf = body.to_vec();
    let pt = Aes256CbcDec::new_from_slices(&key, &iv)
        .map_err(|_| CTAP1_ERR_OTHER)?
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| CTAP2_ERR_PIN_AUTH_INVALID)?;
    Ok(pt.to_vec())
}

fn aes_encrypt(proto: u8, key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut buf = data.to_vec();
    if proto == 2 {
        let mut iv = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut iv);
        let ct = Aes256CbcEnc::new_from_slices(key, &iv)
            .expect("固定长度密钥/IV")
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("长度块对齐");
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(ct);
        out
    } else {
        Aes256CbcEnc::new_from_slices(key, &[0u8; 16])
            .expect("固定长度密钥/IV")
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("长度块对齐")
            .to_vec()
    }
}

/// 供引擎在签名类命令中校验 pinUvAuthParam。
pub fn verify_operation_auth(
    proto: &PinProtocol2,
    store: &dyn PinStore,
    pin_auth: Option<&[u8]>,
    client_data_hash: &[u8],
) -> Result<bool, u8> {
    match pin_auth {
        None => Ok(false),
        Some(auth) => {
            if proto.verify_token_auth(store, auth, client_data_hash) {
                Ok(true)
            } else {
                Err(CTAP2_ERR_PIN_AUTH_INVALID)
            }
        }
    }
}

/// 兼容 CTAP2.1：清除 token 时同时清理协商状态。
pub fn wipe(secret: &mut Vec<u8>) {
    secret.zeroize();
}
