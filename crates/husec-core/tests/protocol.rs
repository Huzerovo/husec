//! 协议层验收用例（AC-005、SEC-003、SEC-004 的自动化部分）。

use husec_core::crypto;
use husec_core::ctap::cbor;
use husec_core::error::TunnelError;
use husec_core::proto::control::ControlMessage;
use husec_core::proto::frame::{Frame, FrameDecoder, MAX_CONTEXT};
use husec_core::proto::{SeqRecv, SeqSend};

#[test]
fn seq_window_rejects_replay_and_gap() {
    let mut seq = SeqRecv::new();
    assert!(seq.check(0).is_ok());
    assert!(seq.check(1).is_ok());
    assert_eq!(seq.check(0).unwrap_err(), TunnelError::ReplayDetected);
    let mut seq = SeqRecv::new();
    assert_eq!(seq.check(1).unwrap_err(), TunnelError::SeqGap);
    let mut seq = SeqRecv::new();
    seq.check(0).unwrap();
    assert_eq!(seq.check(5).unwrap_err(), TunnelError::SeqGap);
}

#[test]
fn seq_send_is_monotonic() {
    let mut s = SeqSend::new();
    assert_eq!(s.take(), 0);
    assert_eq!(s.take(), 1);
    assert_eq!(s.take(), 2);
}

#[test]
fn frame_roundtrip_with_context() {
    let sid = [7u8; 16];
    let f = Frame::data(sid, 3, Some([1u8; 32]), Some([2u8; 32]), vec![0x04]);
    let encoded = f.encode();
    let mut dec = FrameDecoder::new(32768);
    dec.feed(&encoded);
    let out = dec.next_frame().unwrap().unwrap();
    assert_eq!(out.header.session_id, sid);
    assert_eq!(out.header.seq, 3);
    assert_eq!(out.header.rp_id_hash, Some([1u8; 32]));
    assert_eq!(out.header.cred_id_hash, Some([2u8; 32]));
    assert_eq!(out.payload, vec![0x04]);
}

#[test]
fn frame_rejects_bad_versions_and_flags() {
    let mut f = Frame::data([0u8; 16], 0, None, None, vec![0x04]);
    f.header.version = 2;
    assert_eq!(
        Frame::decode_body(&f.encode_body(), 32768).unwrap_err(),
        TunnelError::VersionMismatch
    );

    let mut f = Frame::data([0u8; 16], 0, None, None, vec![0x04]);
    f.header.flags = 1;
    assert_eq!(
        Frame::decode_body(&f.encode_body(), 32768).unwrap_err(),
        TunnelError::FrameInvalid
    );

    // payload_len 与实际不一致
    let mut body = Frame::data([0u8; 16], 0, None, None, vec![1, 2, 3]).encode_body();
    body.pop();
    assert_eq!(
        Frame::decode_body(&body, 32768).unwrap_err(),
        TunnelError::FrameInvalid
    );
}

#[test]
fn frame_rejects_oversize_without_body() {
    let mut dec = FrameDecoder::new(1024);
    let len = (1024 + MAX_CONTEXT + 100) as u32;
    dec.feed(&len.to_be_bytes());
    assert_eq!(dec.next_frame().unwrap_err(), TunnelError::FrameTooLarge);
}

#[test]
fn control_messages_roundtrip() {
    let msg = ControlMessage::SessionInit {
        ver: 1,
        a_nonce: [9u8; 32],
        caps: 0x7f,
        peer_id: Some("remote".into()),
    };
    let enc = msg.encode();
    assert_eq!(ControlMessage::decode(&enc).unwrap(), msg);

    let msg = ControlMessage::PairChallenge {
        ver: 1,
        b_nonce: [3u8; 32],
        spki_b: [4u8; 32],
        code_id: [5u8; 8],
    };
    assert_eq!(ControlMessage::decode(&msg.encode()).unwrap(), msg);

    // 未知 tag 必须拒绝
    let evil = cbor::encode(&cbor::imap(vec![(1, cbor::text("UNKNOWN"))]));
    assert_eq!(
        ControlMessage::decode(&evil).unwrap_err(),
        TunnelError::FrameInvalid
    );
}

#[test]
fn canonical_cbor_is_enforced() {
    // 非 canonical：键 "type" 写在 "alg" 之前（长度顺序错误）
    let bad = {
        let v = cbor::map(vec![
            (cbor::text("type"), cbor::text("public-key")),
            (cbor::text("alg"), cbor::integer(-7i64)),
        ]);
        cbor::encode(&v)
    };
    assert!(cbor::decode_canonical(&bad).is_err());

    let good = {
        let v = cbor::map(vec![
            (cbor::text("alg"), cbor::integer(-7i64)),
            (cbor::text("type"), cbor::text("public-key")),
        ]);
        cbor::encode(&v)
    };
    assert!(cbor::decode_canonical(&good).is_ok());
}

#[test]
fn session_binding_depends_on_exporter() {
    let (sid_a, tag_a) = crypto::derive_session_binding(&[1u8; 32]);
    let (sid_b, tag_b) = crypto::derive_session_binding(&[2u8; 32]);
    assert_ne!(sid_a, sid_b);
    assert_ne!(tag_a, tag_b);

    let (sid_again, tag_again) = crypto::derive_session_binding(&[1u8; 32]);
    assert_eq!(sid_a, sid_again);
    assert_eq!(tag_a, tag_again);
}

#[test]
fn pairing_proofs_are_side_bound() {
    let key = crypto::derive_pair_key(&[7u8; 32], "123456");
    let a = crypto::pairing_proof(
        &key, b'A', &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], &[5u8; 8],
    );
    let b = crypto::pairing_proof(
        &key, b'B', &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], &[5u8; 8],
    );
    assert_ne!(a, b);
    let key2 = crypto::derive_pair_key(&[7u8; 32], "654321");
    let a2 = crypto::pairing_proof(
        &key2, b'A', &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], &[5u8; 8],
    );
    assert_ne!(a, a2);
}

#[test]
fn policy_blocks_remote_credential_creation_by_default() {
    use husec_core::ctap::meta::{Operation, RequestMeta};
    use husec_core::policy::{BackendKind, PolicyConfig, PolicyEngine};

    let engine = PolicyEngine::new(PolicyConfig::default(), BackendKind::Remote);
    let meta = RequestMeta {
        cmd: 0x01,
        operation: Operation::MakeCredential,
        rp_id: Some("example.com".into()),
        ..Default::default()
    };
    assert!(engine.select(&meta).is_err(), "默认必须禁止远程创建凭据");

    let cfg = PolicyConfig {
        allow_remote_create: true,
        ..Default::default()
    };
    let engine = PolicyEngine::new(cfg, BackendKind::Remote);
    let sel = engine.select(&meta).unwrap();
    assert_eq!(sel.backend, BackendKind::Remote);
}

#[test]
fn policy_honours_rp_remote_ban() {
    use husec_core::ctap::meta::{Operation, RequestMeta};
    use husec_core::policy::{BackendKind, PolicyConfig, PolicyEngine, RpRule};
    use std::collections::HashMap;

    let mut cfg = PolicyConfig {
        fallback_order: vec![BackendKind::Software, BackendKind::Remote],
        ..Default::default()
    };
    let mut rules = HashMap::new();
    rules.insert(
        "bank.example".to_string(),
        RpRule {
            allow_remote: false,
            ..Default::default()
        },
    );
    cfg.rp_rules = rules;
    let engine = PolicyEngine::new(cfg, BackendKind::Remote);
    let meta = RequestMeta {
        cmd: 0x02,
        operation: Operation::GetAssertion,
        rp_id: Some("bank.example".into()),
        ..Default::default()
    };
    let sel = engine.select(&meta).unwrap();
    assert_eq!(sel.backend, BackendKind::Software);
    assert!(sel.switch);
}
