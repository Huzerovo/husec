//! 隧道协议层。

pub mod control;
pub mod frame;
pub mod session;

pub use control::{ApprovalMode, ControlMessage};
pub use frame::{
    Frame, FrameDecoder, FrameHeader, FrameType, DEFAULT_MAX_PAYLOAD, HEADER_FIXED,
    MAX_MAX_PAYLOAD, MIN_MAX_PAYLOAD, VERSION as FRAME_VERSION,
};
pub use session::{SeqRecv, SeqSend};
