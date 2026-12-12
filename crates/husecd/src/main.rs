//! husecd：设备 A 守护进程。
//!
//! 部分设备、审批和发现接口由运行时配置或后续 IPC 路径调用；在没有
//! 对应平台能力的构建中它们会保持未使用，不能因此被误删。
#![allow(dead_code)]

mod backends;
mod bridge;
mod daemon;
mod discovery;
mod hid;
mod ipc;
mod uhid;
mod va;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use clap::Parser;
use husec_core::audit::AuditLog;
use husec_core::authn::EngineConfig;
use husec_core::backend::AuthenticatorBackend;
use husec_core::config::Config;
use husec_core::policy::{BackendKind, PolicyEngine};
use husec_core::store::AppStore;
use husec_core::transport::Identity;
use tokio::sync::mpsc;

use crate::backends::hw::HardwareBackend;
use crate::backends::remote::RemoteBackend;
use crate::daemon::Daemon;
use crate::discovery::Discovery;
use crate::hid::{cbor_packets, HidAction, HidServer};
use crate::uhid::{UhidDevice, UhidEvent};
use crate::va::{ApprovalHub, AutoApprover, LocalApprover, VirtualAuthenticator};

#[derive(Parser, Debug)]
#[command(
    name = "husecd",
    version,
    about = "RemoteFIDO 设备 A 守护进程（虚拟 CTAP2 认证器）"
)]
struct Cli {
    /// 配置文件路径
    #[arg(short, long, default_value = "/etc/husec/config.yaml")]
    config: PathBuf,
    /// 控制面 Unix socket
    #[arg(long, default_value = "/run/husec/control.sock")]
    socket: PathBuf,
    /// 覆盖 /dev/uhid 路径
    #[arg(long)]
    uhid: Option<String>,
    /// 覆盖状态目录
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// 仅校验配置后退出
    #[arg(long)]
    check_config: bool,
    /// 日志级别
    #[arg(long, default_value = "info")]
    log_level: String,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| cli.log_level.clone());
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(format!("husecd={filter},husec_core={filter}"))
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cfg = husec_core::config::load(&cli.config).map_err(|e| anyhow::anyhow!("{e}"))?;
    if cli.check_config {
        println!("配置合法：{}", cli.config.display());
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()?;
    rt.block_on(run(cli, cfg))
}

async fn run(cli: Cli, cfg: Config) -> anyhow::Result<()> {
    let state_dir = cli
        .state_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(&cfg.storage.state_dir));
    std::fs::create_dir_all(&state_dir).context("创建状态目录失败")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
    }
    let audit_dir = PathBuf::from(&cfg.storage.audit_dir);
    std::fs::create_dir_all(&audit_dir).context("创建审计目录失败")?;

    let audit = Arc::new(
        AuditLog::open(
            &audit_dir,
            cfg.storage.audit_max_bytes,
            cfg.storage.audit_retention_days,
        )
        .map_err(|e| anyhow::anyhow!(e))?,
    );

    let identity_path = state_dir.join("identity.pem");
    let identity =
        Arc::new(Identity::load_or_create(&identity_path).map_err(|e| anyhow::anyhow!(e))?);
    // root 运行时把身份私钥交给 input 组只读，供用户级 web-bridge 建立 TLS 客户端身份。
    harden_identity(&identity_path);
    let my_fp = identity.fingerprint().unwrap_or([0u8; 32]);
    tracing::info!(fp = %hex::encode(my_fp), "设备身份已就绪");

    let app_store =
        Arc::new(AppStore::open(&state_dir.join("husec.db")).map_err(|e| anyhow::anyhow!(e))?);

    // 软件后端引擎
    let engine_cfg = EngineConfig {
        aaguid: {
            let mut a = [0u8; 16];
            a.copy_from_slice(&my_fp[..16]);
            a
        },
        rk_enabled: true,
        uv_enabled: true,
        transports: cfg.virtual_authenticator.transports.clone(),
        max_credentials: 100,
        require_uv_for_rk: false,
    };
    let (engine, key_store) = backends::sw::build_engine(
        engine_cfg,
        &cfg.software,
        &state_dir.join("authn.db"),
        &state_dir,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    tracing::info!(
        key_store = %key_store.effective,
        fallback = key_store.fallback,
        "软件后端已就绪"
    );

    // 文件后端回退需要用户显式确认（确认状态持久化在应用库中）。
    let backend_confirmed = app_store
        .get_setting("file_backend_confirmed")
        .ok()
        .flatten()
        .as_deref()
        == Some("1");
    if key_store.fallback && !backend_confirmed {
        tracing::warn!("检测到 TPM→文件后端自动降级且尚未确认；请运行 `husecctl confirm-backend`");
    }

    // 策略引擎
    let policy = Arc::new(PolicyEngine::new(cfg.policy.clone(), cfg.active_backend));

    // 后端集合
    let mut backends: HashMap<BackendKind, Arc<dyn AuthenticatorBackend>> = HashMap::new();
    backends.insert(
        BackendKind::Software,
        Arc::new(husec_core::backend::LocalBackend::new(engine.clone())),
    );
    backends.insert(BackendKind::Hardware, Arc::new(HardwareBackend::new()));

    // 用户级 web-bridge 的本地 socket（守护进程只做本地 RPC，不做网络解析）
    let bridge_path = std::path::Path::new(&cfg.tunnel.bridge_socket);
    let bridge = match bridge::BridgeServer::bind(bridge_path).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(
                error = %e,
                socket = %bridge_path.display(),
                "无法监听 web-bridge socket；远程后端不可用"
            );
            bridge::BridgeServer::disabled(bridge_path)
        }
    };

    // 远程后端（取首个手动对端）
    let mut remote_backend: Option<Arc<RemoteBackend>> = None;
    if let Some(peer) = cfg.manual_peers.first().cloned() {
        match husec_core::transport::parse_endpoint(&peer.endpoint) {
            Ok((_host, _addr)) => {
                let fp = peer.fingerprint().or_else(|| {
                    app_store
                        .get_pairing(&peer.id)
                        .ok()
                        .flatten()
                        .and_then(|p| husec_core::pairing::parse_fingerprint(&p.spki_sha256))
                });
                let rb = Arc::new(RemoteBackend::new(
                    bridge.clone(),
                    peer.endpoint.clone(),
                    peer.id.clone(),
                    fp,
                    cfg.tunnel.max_frame_payload,
                    std::time::Duration::from_secs(cfg.tunnel.connect_timeout_s),
                    std::time::Duration::from_secs(cfg.tunnel.approval_timeout_s + 10),
                ));
                backends.insert(BackendKind::Remote, rb.clone());
                remote_backend = Some(rb);
                tracing::info!(peer = %peer.id, endpoint = %peer.endpoint, "远程后端已配置");
            }
            Err(e) => tracing::warn!(error = %e, "手动对端地址非法，远程后端不可用"),
        }
    } else {
        tracing::info!("未配置手动对端，远程后端不可用");
    }

    // 审批通道
    let hub = Arc::new(ApprovalHub::new());
    let approver: Arc<dyn LocalApprover> = if cfg.approval.auto_approve {
        tracing::warn!("已启用 auto_approve：本地审批被跳过，仅限研发环境");
        Arc::new(AutoApprover {
            uv: cfg.approval.auto_approve_uv,
        })
    } else {
        hub.clone()
    };

    // 输入报告发送通道（uhid → 浏览器）
    let (input_tx, input_rx) = mpsc::unbounded_channel::<Vec<[u8; 64]>>();

    let va = Arc::new(VirtualAuthenticator::new(
        policy.clone(),
        backends,
        audit.clone(),
        approver,
        Some(input_tx.clone()),
        cfg.virtual_authenticator.approval_keepalive_ms,
        // file 后端：UV 由本地审批完成，不要求用户设置/输入 PIN。
        key_store.effective == "file",
    ));

    let discovery = Arc::new(Discovery::start(
        &cfg.discovery.service_type,
        cfg.discovery.mdns_enabled,
    ));

    // 虚拟 HID 设备
    let uhid_path = cli
        .uhid
        .clone()
        .unwrap_or_else(|| cfg.virtual_authenticator.uhid_path.clone());
    let device = match UhidDevice::create(&uhid_path) {
        Ok(d) => {
            tracing::info!(path = %uhid_path, "虚拟 CTAP2 认证器已创建（/dev/hidrawN）");
            Some(Arc::new(d))
        }
        Err(e) => {
            tracing::error!(error = %e, path = %uhid_path, "无法创建虚拟 HID 设备；仅控制面可用");
            None
        }
    };

    let daemon = Arc::new(Daemon {
        cfg: cfg.clone(),
        config_path: cli.config.clone(),
        identity: identity.clone(),
        va: va.clone(),
        policy: policy.clone(),
        store: app_store.clone(),
        audit: audit.clone(),
        hub: hub.clone(),
        discovery: discovery.clone(),
        input_tx: input_tx.clone(),
        remote: remote_backend,
        bridge: bridge.clone(),
        started: Instant::now(),
        uhid_ready: device.is_some(),
        software_key_store: key_store.effective.clone(),
        file_backend_fallback: key_store.fallback,
        file_backend_confirmed: std::sync::atomic::AtomicBool::new(backend_confirmed),
    });

    // 浏览器 → 守护进程 报告通道
    let (report_tx, mut report_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    if let Some(dev) = device.clone() {
        // 写入任务
        let mut input_rx = input_rx;
        let dev_w = dev.clone();
        tokio::spawn(async move {
            while let Some(packets) = input_rx.recv().await {
                for p in packets {
                    // 单个报告失败不应终止整个写入通道（客户端可能刚关闭）
                    if let Err(e) = dev_w.send_input(&p) {
                        tracing::debug!(error = %e, "写入虚拟 HID 失败（忽略并继续）");
                    }
                }
            }
        });

        // 读取线程
        let dev_r = dev.clone();
        let rtx = report_tx.clone();
        std::thread::spawn(move || loop {
            match dev_r.read_event() {
                // ADD_NOTE 的最小验证闭环：日志必须出现 UHID_START。
                Ok(Some(UhidEvent::Start)) => {
                    tracing::info!(path = %uhid_path, "UHID_START：虚拟 HID 设备已被内核启动");
                }
                Ok(Some(UhidEvent::Open)) => tracing::info!("UHID_OPEN：设备已被客户端打开"),
                Ok(Some(UhidEvent::Close)) => tracing::info!("UHID_CLOSE：客户端已关闭"),
                Ok(Some(UhidEvent::Stop)) => tracing::warn!("UHID_STOP：设备被内核停止"),
                Ok(Some(UhidEvent::Output(data))) => {
                    let mut report = [0u8; 64];
                    let n = data.len().min(64);
                    report[..n].copy_from_slice(&data[..n]);
                    if rtx.send(report.to_vec()).is_err() {
                        break;
                    }
                }
                Ok(Some(UhidEvent::GetReport { id, .. })) => {
                    let _ = dev_r.reply_get_report(id, &[]);
                }
                Ok(Some(UhidEvent::Destroy)) => break,
                Ok(Some(_)) => {}
                Ok(None) => {}
                Err(e) => {
                    // 客户端关闭等瞬时错误不应终止服务
                    tracing::debug!(error = %e, "uhid 读取出错（继续）");
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        });
    } else {
        // 保留通道，避免发送端报错
        let mut input_rx = input_rx;
        tokio::spawn(async move { while input_rx.recv().await.is_some() {} });
    }

    // CTAPHID 处理任务（单任务串行持有通道状态）
    {
        let va = va.clone();
        let tx = input_tx.clone();
        tokio::spawn(async move {
            let mut server = HidServer::new();
            while let Some(report) = report_rx.recv().await {
                match server.on_report(&report) {
                    HidAction::Reply(packets) => {
                        let _ = tx.send(packets);
                    }
                    HidAction::Ctap { cid, request } => {
                        let va = va.clone();
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let resp = va.handle_ctap(cid, &request).await;
                            let _ = tx.send(cbor_packets(cid, &resp));
                        });
                    }
                    HidAction::None => {}
                }
            }
        });
    }

    // 控制面
    {
        let d = daemon.clone();
        let socket = cli.socket.clone();
        tokio::spawn(async move {
            if let Err(e) = ipc::serve(socket, d).await {
                tracing::error!(error = %e, "控制面服务退出");
            }
        });
    }

    audit.write(
        &husec_core::audit::AuditEvent::new("local", "daemon_start", "ok")
            .approval(policy.active().name()),
    );

    println!(
        "husecd 已启动：后端={}，虚拟认证器={}，控制面={}",
        policy.active().name(),
        if device.is_some() {
            "已启用"
        } else {
            "不可用"
        },
        cli.socket.display()
    );

    tokio::signal::ctrl_c().await.ok();
    tracing::info!("收到退出信号，正在关闭");
    audit.write(&husec_core::audit::AuditEvent::new(
        "local",
        "daemon_stop",
        "ok",
    ));
    discovery.shutdown();
    Ok(())
}

/// 身份私钥权限：
/// - root 运行时设为 `0640 root:input`，供用户级 `husec-web-bridge` 读取；
/// - 非 root 运行时仅 `0600`。
#[cfg(unix)]
fn harden_identity(path: &std::path::Path) {
    use std::os::unix::fs::{chown, PermissionsExt};

    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root {
        if let Some(gid) = crate::bridge::group_gid("input") {
            let _ = chown(path, None, Some(gid));
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640));
    } else {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn harden_identity(_path: &std::path::Path) {}
