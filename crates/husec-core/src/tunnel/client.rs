//! 隧道客户端（设备 A）。

use std::net::SocketAddr;
use std::time::Duration;

use crate::crypto;
use crate::error::TunnelError;
use crate::proto::control::{ApprovalMode, ControlMessage};
use crate::proto::frame::{Frame, FrameDecoder, FrameType};
use crate::proto::{SeqRecv, SeqSend};
use crate::transport::{export_keying_material, Identity};

/// 成帧 I/O：一条双向流上的帧读写。
pub struct FrameIo {
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    decoder: FrameDecoder,
}

impl FrameIo {
    pub fn new(
        conn: quinn::Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        max_payload: usize,
    ) -> Self {
        Self {
            conn,
            send,
            recv,
            decoder: FrameDecoder::new(max_payload),
        }
    }

    /// 所属 QUIC 连接（用于 TLS exporter 与会话绑定）。
    pub fn connection(&self) -> quinn::Connection {
        self.conn.clone()
    }

    pub async fn write(&mut self, frame: &Frame) -> Result<(), TunnelError> {
        let bytes = frame.encode();
        self.send
            .write_all(&bytes)
            .await
            .map_err(|_| TunnelError::RemoteUnreachable)?;
        Ok(())
    }

    pub async fn read(&mut self) -> Result<Frame, TunnelError> {
        loop {
            if let Some(frame) = self.decoder.next_frame()? {
                return Ok(frame);
            }
            let mut buf = [0u8; 8192];
            match self.recv.read(&mut buf).await {
                Ok(Some(n)) if n > 0 => self.decoder.feed(&buf[..n]),
                Ok(Some(_)) => continue,
                Ok(None) => return Err(TunnelError::RemoteUnreachable),
                Err(_) => return Err(TunnelError::RemoteUnreachable),
            }
        }
    }

    pub async fn read_timeout(&mut self, dur: Duration) -> Result<Frame, TunnelError> {
        tokio::time::timeout(dur, self.read())
            .await
            .map_err(|_| TunnelError::SessionExpired)?
    }

    /// 只优雅关闭发送方向；不要立即 reset 接收方向，避免对端丢失刚写入的数据。
    pub async fn close(&mut self) {
        let _ = self.send.finish();
    }
}

const ZERO_SID: [u8; 16] = [0u8; 16];

#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// 已配对时固定的对端指纹；配对流程为 `None`。
    pub expected_fp: Option<[u8; 32]>,
    pub max_frame_payload: usize,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub caps: u32,
    pub peer_id: String,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            expected_fp: None,
            max_frame_payload: crate::proto::DEFAULT_MAX_PAYLOAD,
            idle_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(5),
            caps: 0,
            peer_id: "remote".into(),
        }
    }
}

pub struct ClientSession {
    pub conn: quinn::Connection,
    pub io: FrameIo,
    pub session_id: [u8; 16],
    pub peer_fp: [u8; 32],
    pub approval_mode: ApprovalMode,
    pub server_caps: u32,
    seq_send: SeqSend,
    seq_recv: SeqRecv,
    max_payload: usize,
    notices: Vec<ControlMessage>,
}

impl ClientSession {
    pub async fn connect(
        identity: &Identity,
        addr: SocketAddr,
        opts: ClientOptions,
    ) -> Result<Self, TunnelError> {
        let endpoint = crate::transport::client_endpoint(identity, opts.idle_timeout)?;
        let (conn, peer_fp) =
            crate::transport::connect(&endpoint, addr, opts.connect_timeout).await?;

        if let Some(expected) = opts.expected_fp {
            if !crypto::ct_eq(&expected, &peer_fp) {
                conn.close(1u32.into(), b"peer mismatch");
                return Err(TunnelError::PeerIdMismatch);
            }
        }

        let (send, recv) = tokio::time::timeout(opts.handshake_timeout, conn.open_bi())
            .await
            .map_err(|_| TunnelError::HandshakeFailed)?
            .map_err(|_| TunnelError::HandshakeFailed)?;
        let mut io = FrameIo::new(conn.clone(), send, recv, opts.max_frame_payload);
        let mut seq_send = SeqSend::new();
        let mut seq_recv = SeqRecv::new();

        let a_nonce = random32();
        io.write(&Frame::control(
            ZERO_SID,
            seq_send.take(),
            &ControlMessage::SessionInit {
                ver: crate::PROTO_VER,
                a_nonce,
                caps: opts.caps,
                peer_id: Some(opts.peer_id.clone()),
            },
        ))
        .await?;

        let accept = io.read_timeout(opts.handshake_timeout).await?;
        seq_recv.check(accept.header.seq)?;
        if accept.header.typ != FrameType::Control {
            return Err(TunnelError::HandshakeFailed);
        }
        let msg = ControlMessage::decode(&accept.payload)?;
        let (sel_ver, b_nonce, server_sid, server_caps, approval_mode) = match msg {
            ControlMessage::SessionAccept {
                ver,
                sel_ver,
                b_nonce,
                session_id,
                caps,
                approval_mode,
            } => {
                if ver != crate::PROTO_VER || sel_ver != crate::PROTO_VER {
                    return Err(TunnelError::VersionMismatch);
                }
                (sel_ver, b_nonce, session_id, caps, approval_mode)
            }
            _ => return Err(TunnelError::HandshakeFailed),
        };
        let _ = sel_ver;

        let mut ctx = Vec::with_capacity(64);
        ctx.extend_from_slice(&a_nonce);
        ctx.extend_from_slice(&b_nonce);
        let exporter = export_keying_material(&conn, b"EXPORTER-husec-tunnel-v1", &ctx)?;
        let (session_id, auth_tag) = crypto::derive_session_binding(&exporter);
        if !crypto::ct_eq(&session_id, &server_sid) {
            conn.close(2u32.into(), b"session binding");
            return Err(TunnelError::HandshakeFailed);
        }

        io.write(&Frame::control(
            session_id,
            seq_send.take(),
            &ControlMessage::SessionOpen {
                session_id,
                auth_tag,
            },
        ))
        .await?;

        let ready = io.read_timeout(opts.handshake_timeout).await?;
        seq_recv.check(ready.header.seq)?;
        match ControlMessage::decode(&ready.payload)? {
            ControlMessage::SessionReady => {}
            _ => return Err(TunnelError::HandshakeFailed),
        }

        Ok(Self {
            conn,
            io,
            session_id,
            peer_fp,
            approval_mode: ApprovalMode::from_code(approval_mode)
                .unwrap_or(ApprovalMode::PerRequest),
            server_caps,
            seq_send,
            seq_recv,
            max_payload: opts.max_frame_payload,
            notices: Vec::new(),
        })
    }

    /// 发送一次 CTAP 请求并等待响应，途中处理控制帧。
    pub async fn ctap(
        &mut self,
        request: &[u8],
        rp_id_hash: Option<[u8; 32]>,
        cred_id_hash: Option<[u8; 32]>,
        wait: Duration,
    ) -> Result<Vec<u8>, TunnelError> {
        let frame = Frame::data(
            self.session_id,
            self.seq_send.take(),
            rp_id_hash,
            cred_id_hash,
            request.to_vec(),
        );
        self.io.write(&frame).await?;

        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(TunnelError::SessionExpired);
            }
            let frame = self.io.read_timeout(remaining).await?;
            self.seq_recv.check(frame.header.seq)?;
            if frame.header.session_id != self.session_id {
                return Err(TunnelError::SessionExpired);
            }
            match frame.header.typ {
                FrameType::Data => return Ok(frame.payload),
                FrameType::Error => {
                    let (err, _) = ControlMessage::decode_error(&frame.payload)?;
                    return Err(err);
                }
                FrameType::Control => {
                    let msg = ControlMessage::decode(&frame.payload)?;
                    match &msg {
                        ControlMessage::Ping { nonce } => {
                            self.send_control(&ControlMessage::Pong { nonce: *nonce })
                                .await?;
                        }
                        ControlMessage::Close { .. } => {
                            return Err(TunnelError::SessionExpired);
                        }
                        _ => self.notices.push(msg),
                    }
                }
            }
        }
    }

    pub async fn send_control(&mut self, msg: &ControlMessage) -> Result<(), TunnelError> {
        let frame = Frame::control(self.session_id, self.seq_send.take(), msg);
        self.io.write(&frame).await
    }

    /// 取出期间收到的通知（AUTH_REQUIRED / APPROVAL_REQUEST / USER_APPROVAL 等）。
    pub fn take_notices(&mut self) -> Vec<ControlMessage> {
        std::mem::take(&mut self.notices)
    }

    pub async fn close(mut self) {
        let _ = self
            .send_control(&ControlMessage::Close {
                code: 0,
                reason: None,
            })
            .await;
        self.io.close().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        self.conn.close(0u32.into(), b"bye");
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }
}

pub fn random32() -> [u8; 32] {
    use rand::RngCore;
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

pub struct PairOutcome {
    pub peer_id: String,
    pub peer_fp: [u8; 32],
    pub label: String,
}

/// 配对：A 侧使用 B 屏幕上的 6 位码。
pub async fn pair(
    identity: &Identity,
    addr: SocketAddr,
    code: &str,
    peer_id: &str,
    label: &str,
    timeout: Duration,
) -> Result<PairOutcome, TunnelError> {
    let code = crate::pairing::normalize_code(code).ok_or(TunnelError::PairingFailed)?;
    let endpoint = crate::transport::client_endpoint(identity, Duration::from_secs(30))?;
    let (conn, peer_fp) = crate::transport::connect(&endpoint, addr, timeout).await?;
    let (send, recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| TunnelError::PairingFailed)?
        .map_err(|_| TunnelError::PairingFailed)?;
    let mut io = FrameIo::new(conn.clone(), send, recv, 8192);
    let my_fp = identity
        .fingerprint()
        .map_err(|_| TunnelError::PairingFailed)?;
    let a_nonce = random32();

    io.write(&Frame::control(
        ZERO_SID,
        0,
        &ControlMessage::PairBegin {
            ver: crate::PROTO_VER,
            a_nonce,
            spki_a: my_fp,
        },
    ))
    .await?;

    let challenge = io.read_timeout(timeout).await?;
    let (b_nonce, spki_b, code_id) = match ControlMessage::decode(&challenge.payload)? {
        ControlMessage::PairChallenge {
            ver,
            b_nonce,
            spki_b,
            code_id,
        } => {
            if ver != crate::PROTO_VER {
                return Err(TunnelError::VersionMismatch);
            }
            (b_nonce, spki_b, code_id)
        }
        ControlMessage::PairResult { ok: false, .. } => return Err(TunnelError::PairingFailed),
        _ => return Err(TunnelError::PairingFailed),
    };
    if !crypto::ct_eq(&spki_b, &peer_fp) {
        return Err(TunnelError::PeerIdMismatch);
    }

    let mut ctx = Vec::with_capacity(64);
    ctx.extend_from_slice(&a_nonce);
    ctx.extend_from_slice(&b_nonce);
    let pair_exporter = export_keying_material(&conn, b"EXPORTER-husec-pair-v1", &ctx)?;
    let pair_key = crypto::derive_pair_key(&pair_exporter, &code);
    let proof_a = crypto::pairing_proof(
        &pair_key, b'A', &my_fp, &spki_b, &a_nonce, &b_nonce, &code_id,
    );
    io.write(&Frame::control(
        ZERO_SID,
        1,
        &ControlMessage::PairProve {
            side: b'A',
            proof: proof_a,
        },
    ))
    .await?;

    let prove_b = io.read_timeout(timeout).await?;
    let proof_b = match ControlMessage::decode(&prove_b.payload)? {
        ControlMessage::PairProve { side: b'B', proof } => proof,
        ControlMessage::PairResult { ok: false, .. } => return Err(TunnelError::PairingFailed),
        _ => return Err(TunnelError::PairingFailed),
    };
    let expect_b = crypto::pairing_proof(
        &pair_key, b'B', &my_fp, &spki_b, &a_nonce, &b_nonce, &code_id,
    );
    if !crypto::ct_eq(&proof_b, &expect_b) {
        return Err(TunnelError::PairingFailed);
    }

    // 等待 B 侧用户确认
    let result = io
        .read_timeout(timeout.max(Duration::from_secs(90)))
        .await?;
    match ControlMessage::decode(&result.payload)? {
        ControlMessage::PairResult { ok: true, .. } => {}
        _ => return Err(TunnelError::PairingFailed),
    }
    io.write(&Frame::control(ZERO_SID, 2, &ControlMessage::PairConfirm))
        .await?;

    // 等待 B 确认已落库，避免"A 认为配对成功、B 没有记录"的不一致。
    let ack = io.read_timeout(Duration::from_secs(10)).await?;
    match ControlMessage::decode(&ack.payload)? {
        ControlMessage::PairResult { ok: true, .. } => {}
        _ => return Err(TunnelError::PairingFailed),
    }

    io.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.close(0u32.into(), b"paired");
    Ok(PairOutcome {
        peer_id: peer_id.to_string(),
        peer_fp,
        label: label.to_string(),
    })
}
