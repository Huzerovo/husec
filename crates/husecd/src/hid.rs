//! 设备 A 侧的 CTAPHID 通道管理。

use std::collections::HashMap;

use husec_core::ctaphid::{self, cmd, Assembler, Message, Push, BROADCAST_CID};

pub struct Channel {
    pub assembler: Assembler,
}

pub enum HidAction {
    /// 直接回送输入报告。
    Reply(Vec<[u8; 64]>),
    /// 需要在运行时异步处理一个 CTAP2 请求。
    Ctap {
        cid: u32,
        request: Vec<u8>,
    },
    None,
}

pub struct HidServer {
    channels: HashMap<u32, Channel>,
    next_cid: u32,
}

impl Default for HidServer {
    fn default() -> Self {
        Self::new()
    }
}

impl HidServer {
    pub fn new() -> Self {
        Self {
            channels: HashMap::new(),
            next_cid: 1,
        }
    }

    pub fn on_report(&mut self, report: &[u8]) -> HidAction {
        if report.len() < 7 {
            return HidAction::None;
        }
        let cid = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        let head = report[4];

        if cid == BROADCAST_CID {
            if head != cmd::INIT {
                return HidAction::Reply(vec![error_packet(
                    BROADCAST_CID,
                    ctaphid::err::INVALID_CHANNEL,
                )]);
            }
            return self.handle_init(report);
        }

        if !self.channels.contains_key(&cid) {
            return HidAction::Reply(vec![error_packet(cid, ctaphid::err::INVALID_CHANNEL)]);
        }

        let chan = self.channels.get_mut(&cid).expect("已检查");
        match chan.assembler.push(report) {
            Push::Pending => HidAction::None,
            Push::Malformed => HidAction::Reply(vec![error_packet(cid, ctaphid::err::INVALID_LEN)]),
            Push::TooLarge { cid } => {
                HidAction::Reply(vec![error_packet(cid, ctaphid::err::INVALID_LEN)])
            }
            Push::InvalidSequence { cid, .. } => {
                HidAction::Reply(vec![error_packet(cid, ctaphid::err::INVALID_SEQ)])
            }
            Push::Message(msg) => self.dispatch(msg),
        }
    }

    fn handle_init(&mut self, report: &[u8]) -> HidAction {
        if report.len() < 15 {
            return HidAction::Reply(vec![error_packet(BROADCAST_CID, ctaphid::err::INVALID_LEN)]);
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&report[7..15]);

        let req_cid = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        let cid = if req_cid == BROADCAST_CID {
            let c = 0x0100_0000 | self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1).max(1);
            c
        } else {
            req_cid
        };
        self.channels.entry(cid).or_insert_with(|| Channel {
            assembler: Assembler::new(),
        });

        let mut payload = Vec::with_capacity(17);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&cid.to_be_bytes());
        payload.push(2); // CTAPHID 协议版本
        payload.push(1); // 设备主版本
        payload.push(0);
        payload.push(0);
        payload.push(0x05); // 能力位：WINK + CBOR
                            // 规范要求 INIT 响应在与请求相同的通道上返回（广播 INIT → 广播 CID），
                            // 新分配的 CID 仅出现在 payload 中；libfido2 依赖该行为。
        let reply_cid = if req_cid == BROADCAST_CID {
            BROADCAST_CID
        } else {
            cid
        };
        let packets = ctaphid::encode(reply_cid, cmd::INIT, &payload).unwrap_or_default();
        HidAction::Reply(packets)
    }

    fn dispatch(&mut self, msg: Message) -> HidAction {
        let cid = msg.cid;
        match msg.cmd {
            cmd::PING => {
                let packets = ctaphid::encode(cid, cmd::PING, &msg.payload).unwrap_or_default();
                HidAction::Reply(packets)
            }
            cmd::WINK | cmd::LOCK => HidAction::Reply(vec![empty_packet(cid)]),
            cmd::CANCEL => HidAction::Reply(vec![empty_packet(cid)]),
            cmd::CBOR => HidAction::Ctap {
                cid,
                request: msg.payload,
            },
            // CTAP1/U2F 不在首版范围
            cmd::MSG => HidAction::Reply(vec![error_packet(cid, ctaphid::err::INVALID_CMD)]),
            _ => HidAction::Reply(vec![error_packet(cid, ctaphid::err::INVALID_CMD)]),
        }
    }

    pub fn drop_channel(&mut self, cid: u32) {
        self.channels.remove(&cid);
    }
}

/// 构造 CBOR 响应报告序列。
pub fn cbor_packets(cid: u32, response: &[u8]) -> Vec<[u8; 64]> {
    ctaphid::encode(cid, cmd::CBOR, response).unwrap_or_default()
}

pub fn keepalive_packets(cid: u32) -> Vec<[u8; 64]> {
    ctaphid::encode(
        cid,
        cmd::KEEPALIVE,
        &[husec_core::ctaphid::keepalive::UPNEEDED],
    )
    .unwrap_or_default()
}

pub fn error_packet(cid: u32, code: u8) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = cmd::ERROR;
    p[5..7].copy_from_slice(&1u16.to_be_bytes());
    p[7] = code;
    p
}

fn empty_packet(cid: u32) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p
}
