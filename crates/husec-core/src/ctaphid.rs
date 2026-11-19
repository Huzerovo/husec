//! CTAPHID（FIDO HID 报文协议）编解码。
//!
//! 同时用于两个方向：
//! - 设备 A：作为**服务端**处理来自浏览器/libfido2 的报文（经 `/dev/uhid`）。
//! - 设备 A 的物理后端：作为**客户端**向外部 hidraw 设备发送报文。

pub const BROADCAST_CID: u32 = 0xFFFF_FFFF;
pub const PACKET_SIZE: usize = 64;
pub const MAX_MESSAGE: usize = 7609;
const INIT_PAYLOAD: usize = PACKET_SIZE - 7;
const CONT_PAYLOAD: usize = PACKET_SIZE - 5;

pub mod cmd {
    pub const PING: u8 = 0x81;
    pub const MSG: u8 = 0x83;
    pub const LOCK: u8 = 0x84;
    pub const INIT: u8 = 0x86;
    pub const WINK: u8 = 0x88;
    pub const CBOR: u8 = 0x90;
    pub const CANCEL: u8 = 0x91;
    pub const KEEPALIVE: u8 = 0xBB;
    pub const ERROR: u8 = 0xBF;

    pub fn name(c: u8) -> &'static str {
        match c {
            PING => "PING",
            MSG => "MSG",
            LOCK => "LOCK",
            INIT => "INIT",
            WINK => "WINK",
            CBOR => "CBOR",
            CANCEL => "CANCEL",
            KEEPALIVE => "KEEPALIVE",
            ERROR => "ERROR",
            _ => "UNKNOWN",
        }
    }

    /// 是否需要分配/校验通道。
    pub fn channel_bound(c: u8) -> bool {
        !matches!(c, INIT)
    }
}

pub mod err {
    pub const INVALID_CMD: u8 = 0x01;
    pub const INVALID_PAR: u8 = 0x02;
    pub const INVALID_LEN: u8 = 0x03;
    pub const INVALID_SEQ: u8 = 0x04;
    pub const MSG_TIMEOUT: u8 = 0x05;
    pub const CHANNEL_BUSY: u8 = 0x06;
    pub const INVALID_CHANNEL: u8 = 0x0B;
    pub const OTHER: u8 = 0x7F;
}

/// keepalive 状态码。
pub mod keepalive {
    pub const PROCESSING: u8 = 0x01;
    pub const UPNEEDED: u8 = 0x02;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub cid: u32,
    pub cmd: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtaphidError {
    PayloadTooLarge,
    InvalidLength,
}

impl std::fmt::Display for CtaphidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CtaphidError::PayloadTooLarge => write!(f, "CTAPHID 报文超过 7609 字节"),
            CtaphidError::InvalidLength => write!(f, "CTAPHID 包长度非法"),
        }
    }
}

impl std::error::Error for CtaphidError {}

/// 将完整报文切分为 64 字节 HID 输出报告。
pub fn encode(cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<[u8; PACKET_SIZE]>, CtaphidError> {
    if payload.len() > MAX_MESSAGE {
        return Err(CtaphidError::PayloadTooLarge);
    }
    let mut packets = Vec::with_capacity(1 + payload.len() / CONT_PAYLOAD + 1);
    let mut first = [0u8; PACKET_SIZE];
    first[..4].copy_from_slice(&cid.to_be_bytes());
    first[4] = cmd;
    first[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let n = payload.len().min(INIT_PAYLOAD);
    first[7..7 + n].copy_from_slice(&payload[..n]);
    packets.push(first);

    let mut offset = n;
    let mut seq: u8 = 0;
    while offset < payload.len() {
        let mut p = [0u8; PACKET_SIZE];
        p[..4].copy_from_slice(&cid.to_be_bytes());
        p[4] = seq;
        let n = (payload.len() - offset).min(CONT_PAYLOAD);
        p[5..5 + n].copy_from_slice(&payload[offset..offset + n]);
        packets.push(p);
        offset += n;
        seq = seq.wrapping_add(1);
    }
    Ok(packets)
}

/// 便捷：把报文编码为字节流（用于 hidraw 写入时的拼装）。
pub fn encode_flat(cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, CtaphidError> {
    Ok(encode(cid, cmd, payload)?
        .into_iter()
        .flat_map(|p| p.to_vec())
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    /// 仍在等待后续分片。
    Pending,
    /// 收到完整报文。
    Message(Message),
    /// 续包序号错误，调用方应回 `INVALID_SEQ`。
    InvalidSequence { cid: u32, expected: u8 },
    /// 报文长度声明超过 7609。
    TooLarge { cid: u32 },
    /// 包长度不足 7 字节。
    Malformed,
}

/// 分片重组器。每次交互一个实例（按通道串行）。
#[derive(Debug, Default)]
pub struct Assembler {
    cid: Option<u32>,
    cmd: u8,
    total: usize,
    buf: Vec<u8>,
    next_seq: u8,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.cid.is_some()
    }

    pub fn reset(&mut self) {
        self.cid = None;
        self.buf.clear();
        self.total = 0;
        self.next_seq = 0;
    }

    /// 喂入一个 64 字节（或更短）的 HID 输入报告。
    pub fn push(&mut self, packet: &[u8]) -> Push {
        if packet.len() < 7 {
            return Push::Malformed;
        }
        let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        let head = packet[4];

        // 初始化包：低 7 位为命令（0x80 位表示命令/响应方向，仅 INIT 用于区分）。
        if head & 0x80 != 0 {
            let cmd = head;
            let total = u16::from_be_bytes([packet[5], packet[6]]) as usize;
            if total > MAX_MESSAGE {
                self.reset();
                return Push::TooLarge { cid };
            }
            let mut buf = Vec::with_capacity(total);
            let n = (packet.len() - 7).min(INIT_PAYLOAD).min(total);
            buf.extend_from_slice(&packet[7..7 + n]);
            if buf.len() == total {
                self.reset();
                return Push::Message(Message {
                    cid,
                    cmd,
                    payload: buf,
                });
            }
            self.cid = Some(cid);
            self.cmd = cmd;
            self.total = total;
            self.buf = buf;
            self.next_seq = 0;
            return Push::Pending;
        }

        // 续包
        let Some(active) = self.cid else {
            return Push::InvalidSequence {
                cid,
                expected: 0,
            };
        };
        if active != cid {
            return Push::InvalidSequence {
                cid,
                expected: 0,
            };
        }
        if head != self.next_seq {
            self.reset();
            return Push::InvalidSequence {
                cid,
                expected: self.next_seq,
            };
        }
        let want = self.total - self.buf.len();
        let n = (packet.len() - 5).min(CONT_PAYLOAD).min(want);
        self.buf.extend_from_slice(&packet[5..5 + n]);
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.buf.len() >= self.total {
            let msg = Message {
                cid,
                cmd: self.cmd,
                payload: std::mem::take(&mut self.buf),
            };
            self.reset();
            return Push::Message(msg);
        }
        Push::Pending
    }
}

impl CtaphidError {
    pub fn code(self) -> u8 {
        match self {
            CtaphidError::PayloadTooLarge => err::INVALID_LEN,
            CtaphidError::InvalidLength => err::INVALID_LEN,
        }
    }
}
