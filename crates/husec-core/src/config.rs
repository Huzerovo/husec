//! 配置结构与加载（PLAN.md §11）。
//!
//! 严格模式：未识别字段直接报错，避免安全相关配置因拼写错误而静默失效。

use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::policy::{BackendKind, PolicyConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default)]
    pub virtual_authenticator: VaConfig,
    #[serde(default = "default_active")]
    pub active_backend: BackendKind,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    #[serde(default)]
    pub manual_peers: Vec<ManualPeer>,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub software: SoftwareConfig,
    #[serde(default)]
    pub approval: LocalApprovalConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareConfig {
    /// `file`（默认）或 `tpm`（TPM2）。
    ///
    /// `file` 是默认的生产选项，用于没有 TPM/物理密钥的设备；
    /// 其私钥以机器绑定密钥封装，复制到其他机器后无法解密。
    #[serde(default = "default_backend_key_store")]
    pub key_store: String,
    /// TPM 初始化失败时是否自动回退到封装文件。默认启用。
    ///
    /// 回退后守护进程会记录高风险告警并要求用户确认（`husecctl confirm-backend`）。
    #[serde(default = "yes")]
    pub allow_insecure_fallback: bool,
}

fn default_backend_key_store() -> String {
    "file".into()
}

impl Default for SoftwareConfig {
    fn default() -> Self {
        Self {
            key_store: default_backend_key_store(),
            allow_insecure_fallback: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalApprovalConfig {
    /// 仅研发/自动化环境允许；生产必须走 husecctl approve。
    #[serde(default)]
    pub auto_approve: bool,
    #[serde(default)]
    pub auto_approve_uv: bool,
    #[serde(default = "default_approval_timeout")]
    pub timeout_s: u64,
}

fn one() -> u32 {
    1
}

fn default_active() -> BackendKind {
    BackendKind::Software
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_transports")]
    pub transports: Vec<String>,
    #[serde(default = "default_max_ctaphid")]
    pub max_ctaphid_message: usize,
    #[serde(default = "default_keepalive")]
    pub approval_keepalive_ms: u64,
    /// /dev/uhid 路径，通常无需修改。
    #[serde(default = "default_uhid")]
    pub uhid_path: String,
}

fn yes() -> bool {
    true
}

fn default_transports() -> Vec<String> {
    vec!["usb".into(), "internal".into(), "hybrid".into()]
}

fn default_max_ctaphid() -> usize {
    7609
}

fn default_keepalive() -> u64 {
    80
}

fn default_uhid() -> String {
    "/dev/uhid".into()
}

impl Default for VaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            transports: default_transports(),
            max_ctaphid_message: default_max_ctaphid(),
            approval_keepalive_ms: default_keepalive(),
            uhid_path: default_uhid(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default = "yes")]
    pub mdns_enabled: bool,
    #[serde(default = "default_service_type")]
    pub service_type: String,
}

fn default_service_type() -> String {
    "_remotefido._tcp.local.".into()
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            mdns_enabled: true,
            service_type: default_service_type(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualPeer {
    pub id: String,
    pub endpoint: String,
    #[serde(default)]
    pub pinned_spki_sha256: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

impl ManualPeer {
    pub fn fingerprint(&self) -> Option<[u8; 32]> {
        self.pinned_spki_sha256
            .as_deref()
            .and_then(crate::pairing::parse_fingerprint)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    #[serde(default = "default_max_frame")]
    pub max_frame_payload: usize,
    #[serde(default = "default_idle")]
    pub idle_timeout_s: u64,
    #[serde(default = "default_session_max")]
    pub session_max_s: u64,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_s: u64,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_s: u64,
    /// 用户级 `husec-web-bridge` 的本地 socket（守护进程监听）。
    #[serde(default = "default_bridge_socket")]
    pub bridge_socket: String,
}

fn default_bridge_socket() -> String {
    "/run/husec/web-bridge.sock".into()
}

fn default_max_frame() -> usize {
    32768
}
fn default_idle() -> u64 {
    300
}
fn default_session_max() -> u64 {
    43_200
}
fn default_approval_timeout() -> u64 {
    60
}
fn default_connect_timeout() -> u64 {
    5
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            max_frame_payload: default_max_frame(),
            idle_timeout_s: default_idle(),
            session_max_s: default_session_max(),
            approval_timeout_s: default_approval_timeout(),
            connect_timeout_s: default_connect_timeout(),
            bridge_socket: default_bridge_socket(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    #[serde(default = "default_audit_dir")]
    pub audit_dir: String,
    #[serde(default = "default_retention")]
    pub audit_retention_days: u64,
    #[serde(default = "default_audit_max")]
    pub audit_max_bytes: u64,
}

fn default_state_dir() -> String {
    "/var/lib/husec".into()
}
fn default_audit_dir() -> String {
    "/var/log/husec".into()
}
fn default_retention() -> u64 {
    90
}
fn default_audit_max() -> u64 {
    20 * 1024 * 1024
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            state_dir: default_state_dir(),
            audit_dir: default_audit_dir(),
            audit_retention_days: default_retention(),
            audit_max_bytes: default_audit_max(),
        }
    }
}

// ---------------------------------------------------------------------------
// 远程认证端（网络侧）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_identity")]
    pub identity: String,
    #[serde(default = "default_max_frame")]
    pub max_frame_payload: usize,
    #[serde(default = "default_idle")]
    pub idle_timeout_s: u64,
    #[serde(default)]
    pub approval: ApprovalConfig,
    #[serde(default)]
    pub backends: BackendsConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
}

fn default_listen() -> String {
    "0.0.0.0:8443".into()
}
fn default_identity() -> String {
    "/var/lib/husec-remote/identity.pem".into()
}

impl Default for RemoteConfig {
    fn default() -> Self {
        let storage = StorageConfig {
            state_dir: "/var/lib/husec-remote".into(),
            audit_dir: "/var/log/husec-remote".into(),
            ..Default::default()
        };
        Self {
            version: 1,
            listen: default_listen(),
            identity: default_identity(),
            max_frame_payload: default_max_frame(),
            idle_timeout_s: default_idle(),
            approval: ApprovalConfig::default(),
            backends: BackendsConfig::default(),
            storage,
            discovery: DiscoveryConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    #[serde(default = "default_approval_mode")]
    pub mode: String,
    #[serde(default = "yes")]
    pub show_rp_id: bool,
    #[serde(default = "default_approval_timeout")]
    pub timeout_s: u64,
    #[serde(default = "default_remember_ttl")]
    pub remember_ttl_s: u64,
}

fn default_approval_mode() -> String {
    "per_request".into()
}
fn default_remember_ttl() -> u64 {
    86_400
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            mode: default_approval_mode(),
            show_rp_id: true,
            timeout_s: default_approval_timeout(),
            remember_ttl_s: default_remember_ttl(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendsConfig {
    #[serde(default)]
    pub hardware: BackendToggle,
    #[serde(default)]
    pub software: SoftwareBackendConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct BackendToggle {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareBackendConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_key_store")]
    pub key_store: String,
}

fn default_key_store() -> String {
    "os_keychain".into()
}

impl Default for SoftwareBackendConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            key_store: default_key_store(),
        }
    }
}

// ---------------------------------------------------------------------------
// 加载
// ---------------------------------------------------------------------------

pub fn load(path: &Path) -> Result<Config, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取配置失败: {e}"))?;
    let cfg: Config = serde_yaml::from_str(&raw).map_err(|e| format!("配置解析失败: {e}"))?;
    if cfg.version != 1 {
        return Err(format!("不支持的配置版本: {}", cfg.version));
    }
    validate(&cfg)?;
    Ok(cfg)
}

pub fn load_remote(path: &Path) -> Result<RemoteConfig, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取配置失败: {e}"))?;
    let cfg: RemoteConfig = serde_yaml::from_str(&raw).map_err(|e| format!("配置解析失败: {e}"))?;
    if cfg.version != 1 {
        return Err(format!("不支持的配置版本: {}", cfg.version));
    }
    Ok(cfg)
}

fn validate(cfg: &Config) -> Result<(), String> {
    if cfg.virtual_authenticator.max_ctaphid_message > 7609 {
        return Err("virtual_authenticator.max_ctaphid_message 不得超过 7609".into());
    }
    if cfg.tunnel.max_frame_payload < 1024 || cfg.tunnel.max_frame_payload > 262_144 {
        return Err("tunnel.max_frame_payload 必须在 1024..262144".into());
    }
    for peer in &cfg.manual_peers {
        if !peer.endpoint.starts_with("quic://") {
            return Err(format!(
                "手动对端 {} 的 endpoint 必须使用 quic:// 方案（PROTOCOL.md §2）",
                peer.id
            ));
        }
        if peer.pinned_spki_sha256.is_some() && peer.fingerprint().is_none() {
            return Err(format!("手动对端 {} 的指纹格式非法", peer.id));
        }
    }
    Ok(())
}
