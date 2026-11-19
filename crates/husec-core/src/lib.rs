//! RemoteFIDO 共享核心。
//!
//! 该 crate 同时被设备 A（Linux 守护进程）、设备 B（Linux 调试版）与 Android 端复用，
//! 不依赖任何平台 UI 或特权接口。
//!
//! 模块划分与 `docs/PLAN.md` §5.1 对应。

pub mod audit;
pub mod authn;
pub mod backend;
pub mod config;
pub mod crypto;
pub mod ctap;
pub mod ctaphid;
pub mod error;
#[cfg(feature = "ffi")]
pub mod ffi;

#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();
pub mod mdns;
pub mod pairing;
pub mod policy;
pub mod proto;
pub mod store;
pub mod transport;
pub mod tunnel;
pub mod util;

/// 协议版本（与 ALPN 主版本一致）。
pub const PROTO_VER: u8 = 1;
/// ALPN 标识。
pub const ALPN: &[u8] = b"husec-tunnel/1";
/// 默认 UDP 端口。
pub const DEFAULT_PORT: u16 = 8443;
