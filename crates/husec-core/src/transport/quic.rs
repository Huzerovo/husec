//! QUIC 端点与连接辅助。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;

use crate::crypto::spki_sha256;
use crate::error::TunnelError;

use super::identity::Identity;
use super::pinning::{AcceptAnyClientCert, AcceptAnyServerCert};

/// 固定的 SNI：真实身份由指纹固定，不使用域名。
const SERVER_NAME: &str = "husec.invalid";

pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport_config(idle: Duration) -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.max_idle_timeout(Some(
        idle.try_into()
            .unwrap_or(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))),
    ));
    tc.keep_alive_interval(Some(Duration::from_secs(10)));
    // 关闭 0-RTT（PROTOCOL.md §2.1）
    tc.max_concurrent_bidi_streams(4u32.into());
    Arc::new(tc)
}

pub fn client_endpoint(
    identity: &Identity,
    idle: Duration,
) -> Result<quinn::Endpoint, TunnelError> {
    let provider = crypto_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TunnelError::HandshakeFailed)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert::new(provider.clone())))
        .with_client_auth_cert(identity.cert_chain(), identity.private_key())
        .map_err(|_| TunnelError::HandshakeFailed)?;
    cfg.alpn_protocols = vec![crate::ALPN.to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();

    let quic_cfg = QuicClientConfig::try_from(cfg).map_err(|_| TunnelError::HandshakeFailed)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
    client_cfg.transport_config(transport_config(idle));

    let mut endpoint =
        quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0))).map_err(|e| {
            tracing::warn!(error = %e, "创建 QUIC 客户端端点失败");
            TunnelError::RemoteUnreachable
        })?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

pub fn server_endpoint(
    identity: &Identity,
    listen: SocketAddr,
    idle: Duration,
) -> Result<quinn::Endpoint, TunnelError> {
    let provider = crypto_provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TunnelError::HandshakeFailed)?
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert::new(provider)))
        .with_single_cert(identity.cert_chain(), identity.private_key())
        .map_err(|_| TunnelError::HandshakeFailed)?;
    cfg.alpn_protocols = vec![crate::ALPN.to_vec()];
    cfg.max_early_data_size = 0;

    let quic_cfg = QuicServerConfig::try_from(cfg).map_err(|_| TunnelError::HandshakeFailed)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    server_cfg.transport_config(transport_config(idle));

    quinn::Endpoint::server(server_cfg, listen).map_err(|e| {
        tracing::error!(error = %e, %listen, "监听 QUIC 端口失败");
        TunnelError::RemoteUnreachable
    })
}

/// 建立连接并返回对端指纹（尚未校验）。
pub async fn connect(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<(quinn::Connection, [u8; 32]), TunnelError> {
    let connecting = endpoint
        .connect(addr, SERVER_NAME)
        .map_err(|_| TunnelError::RemoteUnreachable)?;
    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| TunnelError::RemoteUnreachable)?
        .map_err(|e| {
            tracing::debug!(error = %e, "QUIC 握手失败");
            TunnelError::HandshakeFailed
        })?;
    let fp = peer_fingerprint(&conn).ok_or(TunnelError::HandshakeFailed)?;
    crate::crypto::cert_validity_ok(
        &conn
            .peer_identity()
            .and_then(|b| b.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|c| c.first().map(|d| d.to_vec()))
            .unwrap_or_default(),
    )
    .map_err(|_| TunnelError::HandshakeFailed)?;
    Ok((conn, fp))
}

/// 读取对端证书的 SPKI SHA-256。
pub fn peer_fingerprint(conn: &quinn::Connection) -> Option<[u8; 32]> {
    let id = conn.peer_identity()?;
    let certs = id.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let first = certs.first()?;
    spki_sha256(first.as_ref()).ok()
}

/// 会话绑定用的 TLS exporter。
pub fn export_keying_material(
    conn: &quinn::Connection,
    label: &[u8],
    context: &[u8],
) -> Result<[u8; 32], TunnelError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, context)
        .map_err(|_| TunnelError::HandshakeFailed)?;
    Ok(out)
}

pub fn parse_listen(spec: &str) -> Result<SocketAddr, String> {
    use std::net::ToSocketAddrs;
    let addr = spec
        .to_socket_addrs()
        .map_err(|e| format!("解析监听地址 {spec} 失败: {e}"))?
        .next()
        .ok_or_else(|| format!("监听地址 {spec} 无法解析"))?;
    Ok(addr)
}

pub fn parse_endpoint(spec: &str) -> Result<(String, SocketAddr), String> {
    let rest = spec
        .strip_prefix("quic://")
        .ok_or_else(|| format!("endpoint 必须以 quic:// 开头: {spec}"))?;
    let (host, port) = if let Some(stripped) = rest.strip_prefix('[') {
        // IPv6 字面量
        let end = stripped
            .find(']')
            .ok_or_else(|| format!("非法 IPv6 地址: {spec}"))?;
        let host = &stripped[..end];
        let port_part = stripped[end + 1..].trim_start_matches(':');
        (
            host.to_string(),
            if port_part.is_empty() {
                crate::DEFAULT_PORT
            } else {
                port_part.parse().map_err(|_| format!("非法端口: {spec}"))?
            },
        )
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse().map_err(|_| format!("非法端口: {spec}"))?,
            ),
            None => (rest.to_string(), crate::DEFAULT_PORT),
        }
    };
    if host.is_empty() {
        return Err(format!("endpoint 缺少主机: {spec}"));
    }
    use std::net::ToSocketAddrs;
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("解析 {spec} 失败: {e}"))?
        .next()
        .ok_or_else(|| format!("{spec} 无可用地址"))?;
    Ok((host, addr))
}
