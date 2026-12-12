//! 隧道服务端（远程认证端）。

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use crate::audit::AuditEvent;
use crate::authn::{OpContext, SoftwareAuthenticator};
use crate::crypto;
use crate::ctap::meta::{self, Operation};
use crate::ctap::status;
use crate::error::TunnelError;
use crate::pairing::{short_fingerprint, PairingWindow};
use crate::proto::control::{ApprovalMode, ControlMessage};
use crate::proto::frame::{Frame, FrameType};
use crate::proto::FRAME_VERSION;
use crate::proto::{SeqRecv, SeqSend};
use crate::store::{AppStore, Pairing, RememberedApproval};
use crate::tunnel::client::{random32, FrameIo};
use crate::tunnel::provider::{ApprovalOutcome, ApprovalProvider, ApprovalRequest};
use crate::util::{now_unix, short_hex};

const ZERO_SID: [u8; 16] = [0u8; 16];

pub struct ServerContext {
    pub my_fp: [u8; 32],
    pub authn: Arc<SoftwareAuthenticator>,
    pub store: Arc<AppStore>,
    pub audit: Arc<crate::audit::AuditLog>,
    pub approval: Arc<dyn ApprovalProvider>,
    pub pairing: Arc<PairingWindow>,
    pub caps: u32,
    pub approval_mode: ApprovalMode,
    pub approval_timeout: Duration,
    pub remember_ttl_s: u64,
    pub max_frame_payload: usize,
    pub idle_timeout: Duration,
    pub session_max: Duration,
}

struct Session<'a> {
    io: &'a mut FrameIo,
    session_id: [u8; 16],
    seq_send: SeqSend,
    seq_recv: SeqRecv,
    peer_id: String,
    /// per_session 粒度已批准的 RP。
    approved_rps: HashSet<String>,
    started: tokio::time::Instant,
}

impl Session<'_> {
    fn sid(&self) -> [u8; 16] {
        self.session_id
    }
}

/// 处理一条已建立的 QUIC 连接。
pub async fn serve_connection(
    conn: quinn::Connection,
    ctx: Arc<ServerContext>,
) -> Result<(), TunnelError> {
    let peer_fp = crate::transport::peer_fingerprint(&conn).ok_or(TunnelError::HandshakeFailed)?;
    let remaining = ctx.idle_timeout;
    let (send, recv) = tokio::time::timeout(remaining, conn.accept_bi())
        .await
        .map_err(|_| TunnelError::HandshakeFailed)?
        .map_err(|_| TunnelError::HandshakeFailed)?;
    let mut io = FrameIo::new(conn.clone(), send, recv, ctx.max_frame_payload);

    let first = io.read_timeout(Duration::from_secs(10)).await?;
    let msg = ControlMessage::decode(&first.payload)?;

    let result = match msg {
        ControlMessage::PairBegin { .. } => handle_pairing(&mut io, &msg, &ctx, peer_fp).await,
        ControlMessage::SessionInit { .. } => handle_session(&mut io, &msg, &ctx, peer_fp).await,
        _ => Err(TunnelError::FrameInvalid),
    };

    io.close().await;
    // 留出时间让最后写入的帧（例如配对确认）真正送达对端
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.close(0u32.into(), b"done");
    if let Err(e) = &result {
        tracing::debug!(error = %e, "连接结束");
    }
    Ok(())
}

async fn handle_pairing(
    io: &mut FrameIo,
    first: &ControlMessage,
    ctx: &Arc<ServerContext>,
    peer_fp: [u8; 32],
) -> Result<(), TunnelError> {
    let (ver, a_nonce, spki_a) = match first {
        ControlMessage::PairBegin {
            ver,
            a_nonce,
            spki_a,
        } => (*ver, *a_nonce, *spki_a),
        _ => return Err(TunnelError::FrameInvalid),
    };
    if ver != crate::PROTO_VER {
        return Err(TunnelError::VersionMismatch);
    }
    if !crypto::ct_eq(&spki_a, &peer_fp) {
        // 声明的指纹必须与实际证书一致
        let _ = send_pair_result(io, false, None, None).await;
        ctx.audit.write(
            &AuditEvent::new("remote->local", "pairing", "peer_id_mismatch")
                .peer(&short_fingerprint(&peer_fp))
                .err(TunnelError::PeerIdMismatch.code()),
        );
        return Err(TunnelError::PeerIdMismatch);
    }

    let Some(code) = ctx.pairing.current() else {
        let _ = send_pair_result(io, false, None, None).await;
        return Err(TunnelError::PairingRequired);
    };

    let b_nonce = random32();
    io.write(&Frame::control(
        ZERO_SID,
        0,
        &ControlMessage::PairChallenge {
            ver: crate::PROTO_VER,
            b_nonce,
            spki_b: ctx.my_fp,
            code_id: code.code_id,
        },
    ))
    .await?;

    let prove = io.read_timeout(Duration::from_secs(20)).await?;
    let proof_a = match ControlMessage::decode(&prove.payload)? {
        ControlMessage::PairProve { side: b'A', proof } => proof,
        _ => {
            let _ = send_pair_result(io, false, None, None).await;
            return Err(TunnelError::PairingFailed);
        }
    };

    let mut ectx = Vec::with_capacity(64);
    ectx.extend_from_slice(&a_nonce);
    ectx.extend_from_slice(&b_nonce);
    let pair_exporter =
        crate::transport::export_keying_material(&conn_of(io), b"EXPORTER-husec-pair-v1", &ectx)
            .ok();

    // 设计上 exporter 必须可用；不可用即握手失败。
    let Some(pair_exporter) = pair_exporter else {
        let _ = send_pair_result(io, false, None, None).await;
        return Err(TunnelError::HandshakeFailed);
    };

    let pair_key = crypto::derive_pair_key(&pair_exporter, &code.code);
    let expect_a = crypto::pairing_proof(
        &pair_key,
        b'A',
        &peer_fp,
        &ctx.my_fp,
        &a_nonce,
        &b_nonce,
        &code.code_id,
    );
    if !crypto::ct_eq(&expect_a, &proof_a) {
        ctx.audit.write(
            &AuditEvent::new("remote->local", "pairing", "proof_failed")
                .peer(&short_hex(&peer_fp[..8], 8))
                .err(TunnelError::PairingFailed.code()),
        );
        let _ = send_pair_result(io, false, None, None).await;
        return Err(TunnelError::PairingFailed);
    }

    let proof_b = crypto::pairing_proof(
        &pair_key,
        b'B',
        &peer_fp,
        &ctx.my_fp,
        &a_nonce,
        &b_nonce,
        &code.code_id,
    );
    io.write(&Frame::control(
        ZERO_SID,
        1,
        &ControlMessage::PairProve {
            side: b'B',
            proof: proof_b,
        },
    ))
    .await?;

    // 本地用户确认（显示对端指纹）
    let provider = ctx.approval.clone();
    let fp = peer_fp;
    let code_str = code.code.clone();
    let peer_label = format!("peer-{}", short_hex(&peer_fp[..4], 4));
    let label_for_prompt = peer_label.clone();
    let ok = tokio::task::spawn_blocking(move || {
        provider.confirm_pairing(&code_str, &label_for_prompt, &fp)
    })
    .await
    .unwrap_or(false);

    if !ok {
        let _ = send_pair_result(io, false, None, None).await;
        ctx.audit.write(
            &AuditEvent::new("remote->local", "pairing", "denied")
                .peer(&short_hex(&peer_fp[..8], 8)),
        );
        return Err(TunnelError::UserDenied);
    }

    let pairing = Pairing {
        peer_id: peer_label.clone(),
        spki_sha256: hex::encode(peer_fp),
        label: "未命名设备".to_string(),
        created_at: now_unix(),
        last_seen: now_unix(),
        approval_default: ctx.approval_mode.name().to_string(),
    };

    io.write(&Frame::control(
        ZERO_SID,
        2,
        &ControlMessage::PairResult {
            ok: true,
            fp_a: Some(peer_fp),
            fp_b: Some(ctx.my_fp),
        },
    ))
    .await?;

    // 等待 A 的最终确认后再落库。
    let confirm = io.read_timeout(Duration::from_secs(30)).await?;
    match ControlMessage::decode(&confirm.payload)? {
        ControlMessage::PairConfirm => {}
        _ => return Err(TunnelError::PairingFailed),
    }

    if let Err(e) = ctx.store.upsert_pairing(&pairing) {
        tracing::error!(error = %e, "保存配对失败");
        return Err(TunnelError::Internal);
    }
    // 明确告知 A 已落库，A 收到后才算配对完成。
    io.write(&Frame::control(
        ZERO_SID,
        3,
        &ControlMessage::PairResult {
            ok: true,
            fp_a: Some(peer_fp),
            fp_b: Some(ctx.my_fp),
        },
    ))
    .await?;
    ctx.pairing.close();
    ctx.audit
        .write(&AuditEvent::new("remote->local", "pairing", "success").peer(&pairing.peer_id));
    Ok(())
}

/// 从 FrameIo 拿到所属连接（quinn 流自带 connection 引用）。
fn conn_of(io: &FrameIo) -> quinn::Connection {
    io.connection()
}

async fn send_pair_result(
    io: &mut FrameIo,
    ok: bool,
    fp_a: Option<[u8; 32]>,
    fp_b: Option<[u8; 32]>,
) -> Result<(), TunnelError> {
    io.write(&Frame::control(
        ZERO_SID,
        3,
        &ControlMessage::PairResult { ok, fp_a, fp_b },
    ))
    .await
}

async fn handle_session(
    io: &mut FrameIo,
    first: &ControlMessage,
    ctx: &Arc<ServerContext>,
    peer_fp: [u8; 32],
) -> Result<(), TunnelError> {
    let (ver, a_nonce, _caps, claimed_peer) = match first {
        ControlMessage::SessionInit {
            ver,
            a_nonce,
            caps,
            peer_id,
        } => (*ver, *a_nonce, *caps, peer_id.clone()),
        _ => return Err(TunnelError::FrameInvalid),
    };
    if ver != crate::PROTO_VER {
        let _ = io
            .write(&Frame::error(
                ZERO_SID,
                0,
                TunnelError::VersionMismatch,
                None,
            ))
            .await;
        return Err(TunnelError::VersionMismatch);
    }

    // 按指纹查找配对，绝不信任 A 自报的 peer_id。
    let pairings = ctx
        .store
        .list_pairings()
        .map_err(|_| TunnelError::Internal)?;
    let Some(pairing) = pairings
        .into_iter()
        .find(|p| crypto::ct_eq(p.spki_sha256.as_bytes(), hex::encode(peer_fp).as_bytes()))
    else {
        ctx.audit.write(
            &AuditEvent::new("remote->local", "handshake", "unpaired")
                .peer(&short_hex(&peer_fp[..8], 8))
                .err(TunnelError::PairingRequired.code()),
        );
        let _ = io
            .write(&Frame::error(
                ZERO_SID,
                0,
                TunnelError::PairingRequired,
                None,
            ))
            .await;
        return Err(TunnelError::PairingRequired);
    };

    let _ = claimed_peer;
    let b_nonce = random32();
    let mut ectx = Vec::with_capacity(64);
    ectx.extend_from_slice(&a_nonce);
    ectx.extend_from_slice(&b_nonce);
    let exporter = crate::transport::export_keying_material(
        &io.connection(),
        b"EXPORTER-husec-tunnel-v1",
        &ectx,
    )
    .map_err(|_| TunnelError::HandshakeFailed)?;
    let (session_id, auth_tag) = crypto::derive_session_binding(&exporter);

    io.write(&Frame::control(
        ZERO_SID,
        0,
        &ControlMessage::SessionAccept {
            ver: crate::PROTO_VER,
            sel_ver: crate::PROTO_VER,
            b_nonce,
            session_id,
            caps: ctx.caps,
            approval_mode: ctx.approval_mode.code(),
        },
    ))
    .await?;

    let open = io.read_timeout(Duration::from_secs(5)).await?;
    let (client_sid, client_tag) = match ControlMessage::decode(&open.payload)? {
        ControlMessage::SessionOpen {
            session_id,
            auth_tag,
        } => (session_id, auth_tag),
        _ => return Err(TunnelError::HandshakeFailed),
    };
    if !crypto::ct_eq(&client_sid, &session_id) || !crypto::ct_eq(&client_tag, &auth_tag) {
        let _ = io
            .write(&Frame::error(
                ZERO_SID,
                1,
                TunnelError::HandshakeFailed,
                None,
            ))
            .await;
        return Err(TunnelError::HandshakeFailed);
    }

    io.write(&Frame::control(
        session_id,
        1,
        &ControlMessage::SessionReady,
    ))
    .await?;

    let mut session = Session {
        io,
        session_id,
        seq_send: SeqSend::new_of(2),
        seq_recv: {
            let mut r = SeqRecv::new();
            let _ = r.check(0);
            let _ = r.check(1);
            r
        },
        peer_id: pairing.peer_id.clone(),
        approved_rps: HashSet::new(),
        started: tokio::time::Instant::now(),
    };

    ctx.store.touch_pairing(&session.peer_id, now_unix()).ok();
    ctx.audit
        .write(&AuditEvent::new("remote->local", "session", "established").peer(&session.peer_id));

    let result = session_loop(&mut session, ctx, &pairing).await;
    ctx.audit
        .write(&AuditEvent::new("remote->local", "session", "closed").peer(&session.peer_id));
    result
}

async fn session_loop(
    s: &mut Session<'_>,
    ctx: &Arc<ServerContext>,
    pairing: &Pairing,
) -> Result<(), TunnelError> {
    loop {
        if s.started.elapsed() > ctx.session_max {
            let _ =
                s.io.write(&Frame::error(
                    s.sid(),
                    s.seq_send.take(),
                    TunnelError::SessionExpired,
                    None,
                ))
                .await;
            return Err(TunnelError::SessionExpired);
        }

        let frame = s.io.read_timeout(ctx.idle_timeout).await?;
        s.seq_recv.check(frame.header.seq)?;
        if frame.header.session_id != s.session_id {
            return Err(TunnelError::SessionExpired);
        }

        match frame.header.typ {
            FrameType::Data => {
                handle_data(s, ctx, pairing, frame).await?;
            }
            FrameType::Control => match ControlMessage::decode(&frame.payload)? {
                ControlMessage::Ping { nonce } => {
                    let f =
                        Frame::control(s.sid(), s.seq_send.take(), &ControlMessage::Pong { nonce });
                    s.io.write(&f).await?;
                }
                ControlMessage::Close { .. } => return Ok(()),
                ControlMessage::Cancel { .. } => {
                    // 无进行中操作时忽略
                }
                ControlMessage::UvHint { .. } => {
                    // 仅提示，忽略（SR-003）
                }
                _ => {}
            },
            FrameType::Error => {
                let (err, _) = ControlMessage::decode_error(&frame.payload)?;
                return Err(err);
            }
        }
    }
}

async fn handle_data(
    s: &mut Session<'_>,
    ctx: &Arc<ServerContext>,
    pairing: &Pairing,
    frame: Frame,
) -> Result<(), TunnelError> {
    let req = frame.payload.clone();
    let meta = match meta::parse_strict(&req) {
        Ok(m) => m,
        Err(code) => return respond_status(s, &frame, code).await,
    };

    if matches!(meta.operation, Operation::Unsupported(_)) {
        return respond_status(s, &frame, status::CTAP1_ERR_INVALID_COMMAND).await;
    }

    // 上下文交叉校验（SR-002）：只信自己算出来的值
    let rp_hash = meta.rp_id_hash();
    let cred_hash = meta.credential_id_hash();
    if frame.header.rp_id_hash != rp_hash || frame.header.cred_id_hash != cred_hash {
        ctx.audit.write(
            &AuditEvent::new("remote->local", meta.operation.name(), "context_mismatch")
                .peer(&s.peer_id)
                .session(&s.session_id)
                .rp(meta.rp_id.as_deref().unwrap_or(""))
                .err(TunnelError::ContextMismatch.code()),
        );
        let _ =
            s.io.write(&Frame::error(
                s.sid(),
                s.seq_send.take(),
                TunnelError::ContextMismatch,
                None,
            ))
            .await;
        return Err(TunnelError::ContextMismatch);
    }

    // 凭据归属校验
    if let (Some(cid), Some(rp)) = (meta.credential_id.as_ref(), meta.rp_id.as_ref()) {
        if let Ok(Some(cred)) = ctx.authn.credentials().get(cid) {
            if !cred.rp_id.eq_ignore_ascii_case(rp) {
                ctx.audit.write(
                    &AuditEvent::new(
                        "remote->local",
                        meta.operation.name(),
                        "credential_rp_mismatch",
                    )
                    .peer(&s.peer_id)
                    .session(&s.session_id)
                    .rp(rp)
                    .err(TunnelError::PolicyBlocked.code()),
                );
                return respond_status(s, &frame, status::CTAP2_ERR_NO_CREDENTIALS).await;
            }
        }
    }

    let mut octx = OpContext::default();
    let mut approval_mode = ctx.approval_mode;
    if meta.operation.is_signature_op() {
        let rp_id = meta.rp_id.clone().unwrap_or_default();

        // 已记忆的授权（remember）
        let remembered = ctx
            .store
            .get_approval(&s.peer_id, &rp_id)
            .ok()
            .flatten()
            .filter(|a| a.expires_at > now_unix());

        let has_up = remembered.is_some() || s.approved_rps.contains(&rp_id);
        let need_uv = meta.uv_required;

        if !has_up || need_uv {
            let req_ctx = ApprovalRequest {
                peer_id: s.peer_id.clone(),
                peer_label: pairing.label.clone(),
                rp_id: rp_id.clone(),
                operation: meta.operation.name().to_string(),
                uv_required: need_uv,
                up_required: true,
                timeout: ctx.approval_timeout,
                granularity: ctx.approval_mode,
            };
            let _ =
                s.io.write(&Frame::control(
                    s.sid(),
                    s.seq_send.take(),
                    &ControlMessage::AuthRequired {
                        method: if need_uv { 1 } else { 2 },
                        timeout_s: ctx.approval_timeout.as_secs() as u16,
                    },
                ))
                .await;
            let _ =
                s.io.write(&Frame::control(
                    s.sid(),
                    s.seq_send.take(),
                    &ControlMessage::ApprovalRequest {
                        rp_id: rp_id.clone(),
                        op: if meta.operation == Operation::MakeCredential {
                            1
                        } else {
                            2
                        },
                        granularity: ctx.approval_mode.code(),
                        expires_at: now_unix() + ctx.approval_timeout.as_secs(),
                    },
                ))
                .await;

            let outcome = wait_approval(s, ctx, req_ctx).await;
            if !outcome.allowed {
                let _ =
                    s.io.write(&Frame::control(
                        s.sid(),
                        s.seq_send.take(),
                        &ControlMessage::ApprovalResult {
                            result: 0,
                            granularity: outcome.granularity.code(),
                        },
                    ))
                    .await;
                ctx.audit.write(
                    &AuditEvent::new("remote->local", meta.operation.name(), "denied")
                        .peer(&s.peer_id)
                        .session(&s.session_id)
                        .rp(&rp_id)
                        .err(TunnelError::UserDenied.code()),
                );
                return respond_status(s, &frame, status::CTAP2_ERR_OPERATION_DENIED).await;
            }
            approval_mode = outcome.granularity;
            octx.up_granted = outcome.up;
            octx.uv_granted = outcome.uv;
            if outcome.granularity == ApprovalMode::PerSession {
                s.approved_rps.insert(rp_id.clone());
            }
            if outcome.granularity == ApprovalMode::Remember {
                let _ = ctx.store.put_approval(&RememberedApproval {
                    peer_id: s.peer_id.clone(),
                    rp_id: rp_id.clone(),
                    granularity: "remember".into(),
                    expires_at: now_unix() + ctx.remember_ttl_s,
                });
            }
            let _ =
                s.io.write(&Frame::control(
                    s.sid(),
                    s.seq_send.take(),
                    &ControlMessage::ApprovalResult {
                        result: 1,
                        granularity: outcome.granularity.code(),
                    },
                ))
                .await;
        } else {
            octx.up_granted = true;
            octx.uv_granted = false;
        }
    } else if meta.operation == Operation::Reset {
        let req_ctx = ApprovalRequest {
            peer_id: s.peer_id.clone(),
            peer_label: pairing.label.clone(),
            rp_id: "(authenticatorReset)".into(),
            operation: "reset".into(),
            uv_required: false,
            up_required: true,
            timeout: ctx.approval_timeout,
            granularity: ApprovalMode::PerRequest,
        };
        let outcome = wait_approval(s, ctx, req_ctx).await;
        if !outcome.allowed {
            return respond_status(s, &frame, status::CTAP2_ERR_OPERATION_DENIED).await;
        }
        octx.up_granted = outcome.up;
        octx.uv_granted = outcome.uv;
        approval_mode = ApprovalMode::PerRequest;
    } else {
        // getInfo / clientPIN：无需审批
        octx.up_granted = true;
    }

    let authn = ctx.authn.clone();
    let request = req.clone();
    let response = tokio::task::spawn_blocking(move || authn.handle(&request, &octx))
        .await
        .map_err(|_| TunnelError::Internal)?;

    let resp_frame = Frame::data(
        s.sid(),
        s.seq_send.take(),
        rp_hash,
        cred_hash,
        response.clone(),
    );
    s.io.write(&resp_frame).await?;

    // CTAP2 响应：成功为 `0x00 || CBOR`，失败为单字节非零状态码。
    let ok = response.first().copied() == Some(0x00);
    let ev = AuditEvent::new(
        "remote->local",
        meta.operation.name(),
        if ok { "ok" } else { "ctap_error" },
    )
    .peer(&s.peer_id)
    .session(&s.session_id)
    .rp(meta.rp_id.as_deref().unwrap_or(""))
    .approval(approval_mode.name());
    let ev = if ok {
        ev
    } else {
        ev.err(*response.first().unwrap_or(&0) as u16)
    };
    ctx.audit.write(&ev);
    Ok(())
}

async fn respond_status(s: &mut Session<'_>, frame: &Frame, code: u8) -> Result<(), TunnelError> {
    let resp = Frame::data(
        s.sid(),
        s.seq_send.take(),
        frame.header.rp_id_hash,
        frame.header.cred_id_hash,
        vec![code],
    );
    s.io.write(&resp).await
}

/// 在等待审批的同时监听 CANCEL / PING / CLOSE。
async fn wait_approval(
    s: &mut Session<'_>,
    ctx: &Arc<ServerContext>,
    req: ApprovalRequest,
) -> ApprovalOutcome {
    let provider = ctx.approval.clone();
    let timeout = req.timeout;
    let mut handle = tokio::task::spawn_blocking(move || provider.approve(&req));
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return ApprovalOutcome::denied();
        }
        tokio::select! {
            res = &mut handle => {
                return match res {
                    Ok(outcome) => outcome,
                    Err(_) => ApprovalOutcome::denied(),
                };
            }
            frame = s.io.read_timeout(left) => {
                match frame {
                    Ok(f) => {
                        if s.seq_recv.check(f.header.seq).is_err() {
                            return ApprovalOutcome::denied();
                        }
                        if f.header.typ == FrameType::Control {
                            match ControlMessage::decode(&f.payload) {
                                Ok(ControlMessage::Cancel { .. }) => {
                                    let _ = s.io.write(&Frame::control(
                                        s.sid(), s.seq_send.take(),
                                        &ControlMessage::ApprovalResult { result: 0, granularity: 0 },
                                    )).await;
                                    return ApprovalOutcome::denied();
                                }
                                Ok(ControlMessage::Ping { nonce }) => {
                                    let _ = s.io.write(&Frame::control(
                                        s.sid(), s.seq_send.take(),
                                        &ControlMessage::Pong { nonce },
                                    )).await;
                                }
                                Ok(ControlMessage::Close { .. }) => return ApprovalOutcome::denied(),
                                _ => {}
                            }
                        }
                    }
                    Err(_) => return ApprovalOutcome::denied(),
                }
            }
        }
    }
}

/// 供断言：帧版本一致性。
pub fn frame_version_supported(frame: &Frame) -> bool {
    frame.header.version == FRAME_VERSION
}
