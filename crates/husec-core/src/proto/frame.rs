//! 隧道帧封装（PROTOCOL.md §5、§6）。

use crate::error::TunnelError;
use crate::proto::control::ControlMessage;

pub const VERSION: u8 = 1;
pub const HEADER_FIXED: usize = 33;
pub const MAX_CONTEXT: usize = 64;
pub const DEFAULT_MAX_PAYLOAD: usize = 32768;
pub const MIN_MAX_PAYLOAD: usize = 1024;
pub const MAX_MAX_PAYLOAD: usize = 262144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Data,
    Control,
    Error,
}

impl FrameType {
    pub fn code(self) -> u8 {
        match self {
            FrameType::Data => 0x01,
            FrameType::Control => 0x02,
            FrameType::Error => 0x03,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            0x01 => Some(FrameType::Data),
            0x02 => Some(FrameType::Control),
            0x03 => Some(FrameType::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub typ: FrameType,
    pub flags: u16,
    pub session_id: [u8; 16],
    pub seq: u64,
    pub rp_id_hash: Option<[u8; 32]>,
    pub cred_id_hash: Option<[u8; 32]>,
    pub payload_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn data(
        session_id: [u8; 16],
        seq: u64,
        rp_id_hash: Option<[u8; 32]>,
        cred_id_hash: Option<[u8; 32]>,
        payload: Vec<u8>,
    ) -> Self {
        Frame {
            header: FrameHeader {
                version: VERSION,
                typ: FrameType::Data,
                flags: 0,
                session_id,
                seq,
                rp_id_hash,
                cred_id_hash,
                payload_len: payload.len() as u32,
            },
            payload,
        }
    }

    pub fn control(session_id: [u8; 16], seq: u64, msg: &ControlMessage) -> Self {
        let payload = msg.encode();
        Frame {
            header: FrameHeader {
                version: VERSION,
                typ: FrameType::Control,
                flags: 0,
                session_id,
                seq,
                rp_id_hash: None,
                cred_id_hash: None,
                payload_len: payload.len() as u32,
            },
            payload,
        }
    }

    pub fn error(session_id: [u8; 16], seq: u64, err: TunnelError, detail: Option<&str>) -> Self {
        let payload = ControlMessage::encode_error(err, detail);
        Frame {
            header: FrameHeader {
                version: VERSION,
                typ: FrameType::Error,
                flags: 0,
                session_id,
                seq,
                rp_id_hash: None,
                cred_id_hash: None,
                payload_len: payload.len() as u32,
            },
            payload,
        }
    }

    pub fn encoded_len(&self) -> usize {
        HEADER_FIXED
            + self.header.rp_id_hash.map(|_| 32).unwrap_or(0)
            + self.header.cred_id_hash.map(|_| 32).unwrap_or(0)
            + self.header.payload_len as usize
    }

    /// 编码为 `len(u32 BE) || frame`。
    pub fn encode(&self) -> Vec<u8> {
        let body = self.encode_body();
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn encode_body(&self) -> Vec<u8> {
        let h = &self.header;
        let mut aad_flags = 0u8;
        if h.rp_id_hash.is_some() {
            aad_flags |= 0x01;
        }
        if h.cred_id_hash.is_some() {
            aad_flags |= 0x02;
        }
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(h.version);
        out.push(h.typ.code());
        out.extend_from_slice(&h.flags.to_be_bytes());
        out.extend_from_slice(&h.session_id);
        out.extend_from_slice(&h.seq.to_be_bytes());
        out.push(aad_flags);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        if let Some(rp) = h.rp_id_hash {
            out.extend_from_slice(&rp);
        }
        if let Some(cid) = h.cred_id_hash {
            out.extend_from_slice(&cid);
        }
        out.extend_from_slice(&self.payload);
        out
    }

    /// 解析一个完整帧体（不含长度前缀）。
    pub fn decode_body(body: &[u8], max_payload: usize) -> Result<Frame, TunnelError> {
        if body.len() < HEADER_FIXED {
            return Err(TunnelError::FrameInvalid);
        }
        let version = body[0];
        if version != VERSION {
            return Err(TunnelError::VersionMismatch);
        }
        let typ = FrameType::from_code(body[1]).ok_or(TunnelError::FrameInvalid)?;
        let flags = u16::from_be_bytes([body[2], body[3]]);
        if flags != 0 {
            return Err(TunnelError::FrameInvalid);
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&body[4..20]);
        let seq = u64::from_be_bytes([
            body[20], body[21], body[22], body[23], body[24], body[25], body[26], body[27],
        ]);
        let aad_flags = body[28];
        if aad_flags & !0x03 != 0 {
            return Err(TunnelError::FrameInvalid);
        }
        let payload_len = u32::from_be_bytes([body[29], body[30], body[31], body[32]]) as usize;
        if payload_len > max_payload {
            return Err(TunnelError::FrameTooLarge);
        }
        let mut pos = HEADER_FIXED;
        let mut rp_id_hash = None;
        let mut cred_id_hash = None;
        if aad_flags & 0x01 != 0 {
            let end = pos + 32;
            if body.len() < end {
                return Err(TunnelError::FrameInvalid);
            }
            let mut h = [0u8; 32];
            h.copy_from_slice(&body[pos..end]);
            rp_id_hash = Some(h);
            pos = end;
        }
        if aad_flags & 0x02 != 0 {
            let end = pos + 32;
            if body.len() < end {
                return Err(TunnelError::FrameInvalid);
            }
            let mut h = [0u8; 32];
            h.copy_from_slice(&body[pos..end]);
            cred_id_hash = Some(h);
            pos = end;
        }
        if body.len() != pos + payload_len {
            return Err(TunnelError::FrameInvalid);
        }
        Ok(Frame {
            header: FrameHeader {
                version,
                typ,
                flags,
                session_id,
                seq,
                rp_id_hash,
                cred_id_hash,
                payload_len: payload_len as u32,
            },
            payload: body[pos..].to_vec(),
        })
    }
}

/// 流式解码器：喂入任意长度的字节，产出完整帧。
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    max_payload: usize,
}

impl FrameDecoder {
    pub fn new(max_payload: usize) -> Self {
        let max_payload = max_payload.clamp(MIN_MAX_PAYLOAD, MAX_MAX_PAYLOAD);
        Self {
            buf: Vec::with_capacity(max_payload + HEADER_FIXED + MAX_CONTEXT + 4),
            max_payload,
        }
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// 尝试取出下一帧；数据不足返回 `Ok(None)`。
    pub fn next_frame(&mut self) -> Result<Option<Frame>, TunnelError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len < HEADER_FIXED {
            return Err(TunnelError::FrameInvalid);
        }
        let max_len = HEADER_FIXED + MAX_CONTEXT + self.max_payload;
        if len > max_len {
            // 不读取载荷，直接拒绝。
            return Err(TunnelError::FrameTooLarge);
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let body = self.buf[4..4 + len].to_vec();
        self.buf.drain(..4 + len);
        Frame::decode_body(&body, self.max_payload).map(Some)
    }
}
