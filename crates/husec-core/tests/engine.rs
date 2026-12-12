//! 软件认证器引擎与隧道路径的验收用例（AC-001、AC-004、AC-007）。

use std::sync::Arc;

use husec_core::audit::AuditLog;
use husec_core::authn::keystore::SoftwareKeyStore;
use husec_core::authn::pin::MemoryPinStore;
use husec_core::authn::store::{AuthnDb, Credential};
use husec_core::authn::{EngineConfig, OpContext, SoftwareAuthenticator};
use husec_core::ctap::cbor::{self, Value};
use husec_core::ctap::status;

fn engine() -> (SoftwareAuthenticator, tempdir::TempDir) {
    let dir = tempdir::TempDir::new();
    let db = AuthnDb::open(&dir.path().join("authn.db")).unwrap();
    let keys = SoftwareKeyStore::open(dir.path()).unwrap();
    let cfg = EngineConfig {
        aaguid: [0x11; 16],
        ..Default::default()
    };
    let engine = SoftwareAuthenticator::new(
        cfg,
        Arc::new(db.credentials()),
        Arc::new(keys),
        Arc::new(MemoryPinStore::default()),
    );
    (engine, dir)
}

mod tempdir {
    use std::path::{Path, PathBuf};

    pub struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        pub fn new() -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "husec-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self { path: p }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn make_cred_request(rp: &str, challenge: &[u8]) -> Vec<u8> {
    let req = cbor::map(vec![
        (cbor::integer(1i64), cbor::bytes(crypto_hash(challenge))),
        (
            cbor::integer(2i64),
            cbor::map(vec![
                (cbor::text("id"), cbor::text(rp)),
                (cbor::text("name"), cbor::text(rp)),
            ]),
        ),
        (
            cbor::integer(3i64),
            cbor::map(vec![
                (cbor::text("id"), cbor::bytes(vec![1u8; 16])),
                (cbor::text("name"), cbor::text("alice")),
            ]),
        ),
        (
            cbor::integer(4i64),
            cbor::array(vec![cbor::map(vec![
                (cbor::text("alg"), cbor::integer(-7i64)),
                (cbor::text("type"), cbor::text("public-key")),
            ])]),
        ),
    ]);
    let mut out = vec![0x01];
    out.extend_from_slice(&cbor::encode_canonical(&req));
    out
}

fn get_assert_request(rp: &str, challenge: &[u8], cred_id: &[u8]) -> Vec<u8> {
    let req = cbor::map(vec![
        (cbor::integer(1i64), cbor::text(rp)),
        (cbor::integer(2i64), cbor::bytes(crypto_hash(challenge))),
        (
            cbor::integer(3i64),
            cbor::array(vec![cbor::map(vec![
                (cbor::text("id"), cbor::bytes(cred_id.to_vec())),
                (cbor::text("type"), cbor::text("public-key")),
            ])]),
        ),
    ]);
    let mut out = vec![0x02];
    out.extend_from_slice(&cbor::encode_canonical(&req));
    out
}

fn crypto_hash(data: &[u8]) -> Vec<u8> {
    husec_core::crypto::sha256(data).to_vec()
}

fn parse_response(resp: &[u8]) -> Value {
    assert_eq!(resp.first().copied(), Some(0x00), "期望成功状态字节");
    cbor::decode(&resp[1..]).expect("响应必须是合法 CBOR")
}

#[test]
fn engine_make_credential_and_assertion() {
    let (engine, _dir) = engine();

    let resp = engine.handle(&make_cred_request("example.com", b"c1"), &OpContext::full());
    let map = parse_response(&resp);
    assert_eq!(cbor::get_text(&map, 1), Some("packed"));
    let auth_data = cbor::map_get(&map, 2).and_then(cbor::as_bytes).unwrap();
    assert_eq!(&auth_data[..32], crypto_hash(b"example.com").as_slice());
    assert_eq!(auth_data[32] & 0x40, 0x40, "AT 位必须置位");

    let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_id = &auth_data[55..55 + id_len];
    assert_eq!(id_len, 32);

    let resp = engine.handle(
        &get_assert_request("example.com", b"c2", cred_id),
        &OpContext::full(),
    );
    let map = parse_response(&resp);
    let sign = cbor::map_get(&map, 3).and_then(cbor::as_bytes).unwrap();
    assert!(sign.len() > 64, "DER 签名长度异常");
    assert_eq!(sign[0], 0x30, "必须是 ASN.1 DER");
}

#[test]
fn engine_rejects_unknown_credential() {
    let (engine, _dir) = engine();
    let resp = engine.handle(
        &get_assert_request("example.com", b"c3", &[9u8; 32]),
        &OpContext::full(),
    );
    assert_eq!(resp, vec![status::CTAP2_ERR_NO_CREDENTIALS]);
}

#[test]
fn engine_requires_up() {
    let (engine, _dir) = engine();
    let resp = engine.handle(
        &make_cred_request("example.com", b"c4"),
        &OpContext::default(),
    );
    assert_eq!(resp, vec![status::CTAP2_ERR_UP_REQUIRED]);
}

#[test]
fn engine_rejects_non_canonical_request() {
    let (engine, _dir) = engine();
    // 构造非 canonical CBOR（键顺序错误）
    let v = cbor::map(vec![
        (cbor::integer(2i64), cbor::text("x")),
        (cbor::integer(1i64), cbor::bytes(vec![0u8; 32])),
    ]);
    let mut req = vec![0x01];
    req.extend_from_slice(&cbor::encode(&v));
    let resp = engine.handle(&req, &OpContext::full());
    assert_eq!(resp, vec![status::CTAP2_ERR_INVALID_CBOR]);
}

#[test]
fn engine_get_info_advertises_minimal_set() {
    let (engine, _dir) = engine();
    let resp = engine.handle(&[0x04], &OpContext::default());
    let map = parse_response(&resp);
    let versions = cbor::map_get(&map, 1).and_then(cbor::as_array).unwrap();
    assert!(versions
        .iter()
        .any(|v| cbor::as_text(v) == Some("FIDO_2_0")));
    assert!(cbor::map_get(&map, 6).is_some(), "必须声明 pinProtocols");
}

#[test]
fn audit_log_never_contains_payload() {
    let dir = tempdir::TempDir::new();
    let log = AuditLog::open(dir.path(), 1 << 20, 7).unwrap();
    log.write(
        &husec_core::audit::AuditEvent::new("remote->local", "getAssertion", "ok")
            .peer("peer-1")
            .session(&[1u8; 16])
            .rp("example.com")
            .approval("per_request"),
    );
    let entry = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let text = std::fs::read_to_string(entry).unwrap();
    assert!(text.contains("\"rp_id\":\"example.com\""));
    for forbidden in ["signature", "authData", "private", "pin"] {
        assert!(
            !text.contains(forbidden),
            "审计日志包含敏感字段: {forbidden}"
        );
    }
}

#[test]
fn credential_ids_are_random_and_unique() {
    let (engine, _dir) = engine();
    let mut ids = Vec::new();
    for i in 0..3 {
        let resp = engine.handle(
            &make_cred_request(&format!("rp{i}.example"), b"c5"),
            &OpContext::full(),
        );
        let map = parse_response(&resp);
        let auth = cbor::map_get(&map, 2).and_then(cbor::as_bytes).unwrap();
        let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
        ids.push(auth[55..55 + n].to_vec());
    }
    for i in 0..ids.len() {
        for j in (i + 1)..ids.len() {
            assert_ne!(ids[i], ids[j]);
        }
    }
    let _ = Credential {
        cred_id: vec![],
        rp_id: String::new(),
        user_id: vec![],
        user_name: None,
        user_display_name: None,
        created_at: 0,
        sign_count: 0,
        discoverable: false,
        alg: -7,
        cose_public_key: vec![],
    };
}
