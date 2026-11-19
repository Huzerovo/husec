//! 传输层：证书身份、固定校验、QUIC 端点。

pub mod identity;
pub mod pinning;
pub mod quic;

pub use identity::Identity;
pub use quic::{
    client_endpoint, connect, export_keying_material, parse_endpoint, parse_listen,
    peer_fingerprint, server_endpoint,
};
