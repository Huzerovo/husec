//! 软件认证器引擎：实现 CTAP2 最小命令集。
//!
//! 该引擎被设备 B（Android / Linux）使用，也被设备 A 的 `software` 与 `mock` 后端复用。
//! 私钥操作全部委托给 [`CredentialKeyStore`]，引擎本身不接触私钥。
//!
//! 注意：引擎是**同步**的。平台 UV（生物识别/TPM PIN）由调用方在调用前完成，
//! 并通过 [`OpContext::uv_granted`] 传入。

pub mod keystore;
pub mod pin;
pub mod store;

use std::sync::{Arc, Mutex};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::ctap::cbor::{self, bytes, integer, map, text, Value};
use crate::ctap::status::*;
use crate::util::now_unix;

use self::keystore::{CoseKey, CredentialKeyStore};
use self::pin::{PinProtocol2, PinStore};
use self::store::{Credential, CredentialStore};

/// 单次操作的平台上下文。
#[derive(Debug, Clone, Copy, Default)]
pub struct OpContext {
    /// 平台已完成用户验证（生物识别、系统 PIN、TPM PIN）。
    pub uv_granted: bool,
    /// 平台已完成用户存在确认（点击/按键）。
    pub up_granted: bool,
}

impl OpContext {
    pub fn full() -> Self {
        Self {
            uv_granted: true,
            up_granted: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub aaguid: [u8; 16],
    pub rk_enabled: bool,
    pub uv_enabled: bool,
    pub transports: Vec<String>,
    pub max_credentials: usize,
    pub require_uv_for_rk: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            aaguid: [0u8; 16],
            rk_enabled: true,
            uv_enabled: true,
            transports: vec!["internal".to_string()],
            max_credentials: 100,
            require_uv_for_rk: true,
        }
    }
}

pub struct SoftwareAuthenticator {
    cfg: EngineConfig,
    creds: Arc<dyn CredentialStore>,
    keys: Arc<dyn CredentialKeyStore>,
    pins: Arc<dyn PinStore>,
    pin: Mutex<PinProtocol2>,
}

impl SoftwareAuthenticator {
    pub fn new(
        cfg: EngineConfig,
        creds: Arc<dyn CredentialStore>,
        keys: Arc<dyn CredentialKeyStore>,
        pins: Arc<dyn PinStore>,
    ) -> Self {
        Self {
            cfg,
            creds,
            keys,
            pins,
            pin: Mutex::new(PinProtocol2::new()),
        }
    }

    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    pub fn credentials(&self) -> &Arc<dyn CredentialStore> {
        &self.creds
    }

    pub fn keys(&self) -> &Arc<dyn CredentialKeyStore> {
        &self.keys
    }

    pub fn pin_set(&self) -> bool {
        PinProtocol2::is_set(self.pins.as_ref())
    }

    /// 本地 PIN 校验（用于软件后端的 UV，不暴露给隧道）。
    pub fn verify_pin(&self, pin: &str) -> bool {
        match self.pins.load() {
            Ok(Some(rec)) => crate::crypto::ct_eq(&rec.pin_hash, &pin::pin_hash_of_str(pin)),
            _ => false,
        }
    }

    /// 原始 CTAP2 请求 → 原始响应（成功为 CBOR，失败为单字节状态码）。
    pub fn handle(&self, request: &[u8], ctx: &OpContext) -> Vec<u8> {
        let resp = self.handle_inner(request, ctx);
        if resp.len() == 1 && resp[0] != CTAP1_ERR_SUCCESS {
            tracing::debug!(cmd = cmd::name(request.first().copied().unwrap_or(0)), code = resp[0], "CTAP 命令返回错误");
        }
        resp
    }

    fn handle_inner(&self, request: &[u8], ctx: &OpContext) -> Vec<u8> {
        let Some(cmd) = request.first().copied() else {
            return status_only(CTAP2_ERR_INVALID_CBOR);
        };
        let body = &request[1..];
        tracing::debug!(len = request.len(), cmd = cmd::name(cmd), "CTAP 请求到达");

        if !cmd::is_supported(cmd) {
            return status_only(CTAP1_ERR_INVALID_COMMAND);
        }

        // CTAP2 响应格式：成功为 `0x00 || CBOR`，失败为单字节状态码。
        let ok = |cbor: Vec<u8>| {
            let mut out = Vec::with_capacity(cbor.len() + 1);
            out.push(CTAP1_ERR_SUCCESS);
            out.extend_from_slice(&cbor);
            out
        };

        match cmd {
            cmd::GET_INFO => match self.get_info() {
                Ok(v) => ok(v),
                Err(code) => status_only(code),
            },
            cmd::CLIENT_PIN => match self.handle_client_pin(body, ctx) {
                Ok(v) => ok(v),
                Err(code) => status_only(code),
            },
            cmd::MAKE_CREDENTIAL => match self.make_credential(body, ctx) {
                Ok(v) => ok(v),
                Err(code) => status_only(code),
            },
            cmd::GET_ASSERTION => match self.get_assertion(body, ctx) {
                Ok(v) => ok(v),
                Err(code) => status_only(code),
            },
            cmd::RESET => match self.reset(ctx) {
                Ok(()) => ok(cbor::encode_canonical(&map(vec![]))),
                Err(code) => status_only(code),
            },
            _ => status_only(CTAP1_ERR_INVALID_COMMAND),
        }
    }

    pub fn get_info(&self) -> Result<Vec<u8>, u8> {
        let pin_set = self.pin_set();
        let options = map(vec![
            (text("rk"), Value::Bool(self.cfg.rk_enabled)),
            (text("up"), Value::Bool(true)),
            (text("uv"), Value::Bool(self.cfg.uv_enabled)),
            (text("plat"), Value::Bool(false)),
            (text("clientPin"), Value::Bool(pin_set)),
        ]);
        let algs = cbor::array(vec![map(vec![
            (text("type"), text("public-key")),
            (text("alg"), integer(-7i64)),
        ])]);
        let transports = cbor::array(
            self.cfg
                .transports
                .iter()
                .map(|t| text(t.clone()))
                .collect::<Vec<_>>(),
        );
        let map_v = map(vec![
            (
                integer(1i64),
                cbor::array(vec![text("FIDO_2_0"), text("FIDO_2_1")]),
            ),
            (integer(2i64), cbor::array(vec![])),
            (integer(3i64), bytes(self.cfg.aaguid.to_vec())),
            (integer(4i64), options),
            (integer(5i64), integer(7609i64)),
            (integer(6i64), cbor::array(vec![integer(2i64)])),
            (integer(9i64), transports),
            (integer(10i64), algs),
        ]);
        Ok(cbor::encode_canonical(&map_v))
    }

    fn handle_client_pin(&self, body: &[u8], ctx: &OpContext) -> Result<Vec<u8>, u8> {
        let v = cbor::decode_canonical(body)?;
        let mut pin = self.pin.lock().map_err(|_| CTAP1_ERR_OTHER)?;
        pin.handle(self.pins.as_ref(), &v, ctx.uv_granted)
    }

    fn make_credential(&self, body: &[u8], ctx: &OpContext) -> Result<Vec<u8>, u8> {
        let v = cbor::decode_canonical(body)?;
        let Some(client_data_hash) = cbor::map_get(&v, 1).and_then(cbor::as_bytes) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if client_data_hash.len() != 32 {
            return Err(CTAP1_ERR_INVALID_LENGTH);
        }
        let Some(rp) = cbor::map_get(&v, 2) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let Some(rp_id) = cbor::get_text_key(rp, "id") else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if rp_id.is_empty() {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        }
        let Some(user) = cbor::map_get(&v, 3) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let Some(user_id) = cbor::get_bytes_key(user, "id") else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let user_name = cbor::get_text_key(user, "name").map(|s| s.to_string());
        let user_display = cbor::get_text_key(user, "displayName").map(|s| s.to_string());

        let Some(params) = cbor::map_get(&v, 4).and_then(cbor::as_array) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let es256_ok = params.iter().any(|p| {
            cbor::get_text_key(p, "type") == Some("public-key")
                && cbor::get_i64_key(p, "alg") == Some(-7)
        });
        if !es256_ok {
            return Err(CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }

        let rk = options_bool(&v, "rk").unwrap_or(false);
        let want_uv = options_bool(&v, "uv").unwrap_or(false);
        let want_up = options_bool(&v, "up").unwrap_or(true);
        if !want_up {
            return Err(CTAP2_ERR_INVALID_OPTION);
        }

        // excludeList 检查
        if let Some(list) = cbor::map_get(&v, 5).and_then(cbor::as_array) {
            for entry in list {
                if let Some(id) = cbor::get_bytes_key(entry, "id") {
                    match self.creds.get(id) {
                        Ok(Some(c)) if c.rp_id == rp_id => {
                            return Err(CTAP2_ERR_CREDENTIAL_EXCLUDED)
                        }
                        Ok(_) => {}
                        Err(_) => return Err(CTAP1_ERR_OTHER),
                    }
                }
            }
        }

        let pin_granted = match self.check_pin_auth(&v, client_data_hash) {
            Ok(g) => g,
            Err(code) => return Err(code),
        };
        let uv = ctx.uv_granted || pin_granted;
        if want_uv && !uv {
            return Err(if self.pin_set() {
                CTAP2_ERR_PIN_REQUIRED
            } else {
                CTAP2_ERR_UV_BLOCKED
            });
        }
        if rk && self.cfg.require_uv_for_rk && !uv {
            return Err(CTAP2_ERR_PIN_REQUIRED);
        }
        if !ctx.up_granted {
            return Err(CTAP2_ERR_UP_REQUIRED);
        }

        if self.creds.count().unwrap_or(0) >= self.cfg.max_credentials {
            return Err(CTAP2_ERR_KEY_STORE_FULL);
        }

        let mut cred_id = vec![0u8; 32];
        OsRng.fill_bytes(&mut cred_id);
        let cose = match self.keys.generate(&cred_id) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(error = %e, "生成凭据密钥失败");
                return Err(CTAP1_ERR_OTHER);
            }
        };

        let cred = Credential {
            cred_id: cred_id.clone(),
            rp_id: rp_id.to_string(),
            user_id: user_id.to_vec(),
            user_name,
            user_display_name: user_display,
            created_at: now_unix(),
            sign_count: 0,
            discoverable: rk && self.cfg.rk_enabled,
            alg: -7,
            cose_public_key: cose.to_cbor(),
        };
        if let Err(e) = self.creds.put(&cred) {
            let _ = self.keys.delete(&cred_id);
            tracing::error!(error = %e, "写入凭据失败");
            return Err(CTAP1_ERR_OTHER);
        }

        let flags = 0x01 | if uv { 0x04 } else { 0 } | 0x40;
        let auth_data = build_auth_data(
            rp_id.as_bytes(),
            flags,
            0,
            Some((&self.cfg.aaguid, &cred_id, &cred.cose_public_key)),
        );
        // 自证明（packed self-attestation）：用凭据私钥对 authData||clientDataHash 签名。
        // 相比 fmt=none，兼容性更好（fido2-cred 等工具要求 attestation 字段完整）。
        let mut signed = auth_data.clone();
        signed.extend_from_slice(client_data_hash);
        let (fmt, att_stmt) = match self.keys.sign(&cred.cred_id, &signed, false) {
            Ok(sig) => (
                "packed",
                map(vec![
                    (text("alg"), integer(-7i64)),
                    (text("sig"), bytes(sig)),
                ]),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "自证明签名失败，回退 fmt=none");
                ("none", map(vec![]))
            }
        };
        let resp = map(vec![
            (integer(1i64), text(fmt)),
            (integer(2i64), bytes(auth_data)),
            (integer(3i64), att_stmt),
        ]);
        Ok(cbor::encode_canonical(&resp))
    }

    fn get_assertion(&self, body: &[u8], ctx: &OpContext) -> Result<Vec<u8>, u8> {
        let v = cbor::decode_canonical(body)?;
        let Some(rp_id) = cbor::get_text(&v, 1) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let Some(client_data_hash) = cbor::map_get(&v, 2).and_then(cbor::as_bytes) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if client_data_hash.len() != 32 {
            return Err(CTAP1_ERR_INVALID_LENGTH);
        }
        let want_uv = options_bool(&v, "uv").unwrap_or(false);
        let want_up = options_bool(&v, "up").unwrap_or(true);
        if !want_up {
            return Err(CTAP2_ERR_INVALID_OPTION);
        }

        let pin_granted = match self.check_pin_auth(&v, client_data_hash) {
            Ok(g) => g,
            Err(code) => return Err(code),
        };
        let uv = ctx.uv_granted || pin_granted;
        if want_uv && !uv {
            return Err(if self.pin_set() {
                CTAP2_ERR_PIN_REQUIRED
            } else {
                CTAP2_ERR_UV_BLOCKED
            });
        }
        if !ctx.up_granted {
            return Err(CTAP2_ERR_UP_REQUIRED);
        }

        let allow_list = cbor::map_get(&v, 3).and_then(cbor::as_array);
        let mut candidates: Vec<Credential> = Vec::new();
        match allow_list {
            Some(list) if !list.is_empty() => {
                for entry in list {
                    if let Some(id) = cbor::get_bytes_key(entry, "id") {
                        match self.creds.get(id) {
                            Ok(Some(c)) if c.rp_id == rp_id => {
                                candidates.push(c);
                                break;
                            }
                            Ok(_) => {}
                            Err(_) => return Err(CTAP1_ERR_OTHER),
                        }
                    }
                }
            }
            _ => match self.creds.find_by_rp(rp_id) {
                Ok(mut all) => {
                    all.retain(|c| c.discoverable);
                    candidates = all;
                }
                Err(_) => return Err(CTAP1_ERR_OTHER),
            },
        }

        let Some(cred) = candidates.first() else {
            return Err(CTAP2_ERR_NO_CREDENTIALS);
        };

        let counter = cred.sign_count.wrapping_add(1);
        let flags = 0x01 | if uv { 0x04 } else { 0 };
        let auth_data = build_auth_data(rp_id.as_bytes(), flags, counter, None);

        let mut signed = auth_data.clone();
        signed.extend_from_slice(client_data_hash);
        let signature = match self.keys.sign(&cred.cred_id, &signed, want_uv && !pin_granted) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "签名失败");
                return Err(if e.contains("uv") {
                    CTAP2_ERR_UV_BLOCKED
                } else {
                    CTAP1_ERR_OTHER
                });
            }
        };
        if let Err(e) = self.creds.update_counter(&cred.cred_id, counter) {
            tracing::warn!(error = %e, "更新计数器失败");
        }

        let mut pairs = vec![
            (
                integer(1i64),
                map(vec![
                    (text("id"), bytes(cred.cred_id.clone())),
                    (text("type"), text("public-key")),
                ]),
            ),
            (integer(2i64), bytes(auth_data)),
            (integer(3i64), bytes(signature)),
        ];
        if cred.discoverable {
            let mut user = vec![(text("id"), bytes(cred.user_id.clone()))];
            if let Some(n) = &cred.user_name {
                user.push((text("name"), text(n.clone())));
            }
            if let Some(d) = &cred.user_display_name {
                user.push((text("displayName"), text(d.clone())));
            }
            pairs.push((integer(4i64), map(user)));
            pairs.push((integer(5i64), integer(candidates.len() as i64)));
        }
        Ok(cbor::encode_canonical(&map(pairs)))
    }

    fn reset(&self, ctx: &OpContext) -> Result<(), u8> {
        if !ctx.up_granted {
            return Err(CTAP2_ERR_UP_REQUIRED);
        }
        if let Err(e) = self.creds.delete_all() {
            tracing::error!(error = %e, "清空凭据失败");
            return Err(CTAP1_ERR_OTHER);
        }
        if let Err(e) = self.pins.clear() {
            tracing::error!(error = %e, "清除 PIN 失败");
            return Err(CTAP1_ERR_OTHER);
        }
        if let Ok(mut p) = self.pin.lock() {
            p.clear();
        }
        // 清理所有密钥文件
        if let Ok(all) = self.creds.find_by_rp("") {
            for c in all {
                let _ = self.keys.delete(&c.cred_id);
            }
        }
        Ok(())
    }

    fn check_pin_auth(&self, v: &Value, client_data_hash: &[u8]) -> Result<bool, u8> {
        let Some(pin_auth) = cbor::map_get(v, 8)
            .and_then(cbor::as_bytes)
            .or_else(|| cbor::map_get(v, 6).and_then(cbor::as_bytes))
        else {
            return Ok(false);
        };
        let proto = self.pin.lock().map_err(|_| CTAP1_ERR_OTHER)?;
        if proto.verify_token_auth(self.pins.as_ref(), pin_auth, client_data_hash) {
            Ok(true)
        } else {
            Err(CTAP2_ERR_PIN_AUTH_INVALID)
        }
    }
}

fn options_bool(v: &Value, name: &str) -> Option<bool> {
    let opts = cbor::map_get(v, 7)?;
    if let Value::Map(entries) = opts {
        for (k, val) in entries {
            if cbor::as_text(k) == Some(name) {
                return cbor::as_bool(val);
            }
        }
    }
    None
}

/// 组装 authData。
fn build_auth_data(
    rp_id: &[u8],
    flags: u8,
    counter: u32,
    attested: Option<(&[u8; 16], &[u8], &[u8])>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&crate::crypto::sha256(rp_id));
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    if let Some((aaguid, cred_id, cose)) = attested {
        out.extend_from_slice(aaguid);
        out.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        out.extend_from_slice(cred_id);
        out.extend_from_slice(cose);
    }
    out
}

/// 便捷：由配置生成一个使用平台绑定文件密钥库的引擎（Linux 侧）。
pub fn new_local(
    cfg: EngineConfig,
    db_path: &std::path::Path,
    state_dir: &std::path::Path,
) -> Result<SoftwareAuthenticator, String> {
    let db = store::AuthnDb::open(db_path)?;
    let keys = keystore::SoftwareKeyStore::open(state_dir)?;
    Ok(SoftwareAuthenticator::new(
        cfg,
        Arc::new(db.credentials()),
        Arc::new(keys),
        Arc::new(db.pins()),
    ))
}

/// COSE 公钥编码快捷方式。
pub fn cose_public_key(key: &CoseKey) -> Vec<u8> {
    key.to_cbor()
}
