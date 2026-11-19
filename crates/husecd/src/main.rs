//! husecd：设备 A 守护进程。

mod backends;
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
use husec_core::config::AConfig;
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

    let cfg = husec_core::config::load_a(&cli.config)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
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

async fn run(cli: Cli, mut cfg: AConfig) -> anyhow::Result<()> {
    let state_dir = cli
        .state_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(&cfg.device_a.storage.state_dir));
    std::fs::create_dir_all(&state_dir).context("创建状态目录失败")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
    }
    let audit_dir = PathBuf::from(&cfg.device_a.storage.audit_dir);
    std::fs::create_dir_all(&audit_dir).context("创建审计目录失败")?;

    let audit = Arc::new(
        AuditLog::open(
            &audit_dir,
            cfg.device_a.storage.audit_max_bytes,
            cfg.device_a.storage.audit_retention_days,
        )
        .map_err(|e| anyhow::anyhow!(e))?,
    );

    let identity = Arc::new(
        Identity::load_or_create(&state_dir.join("identity.pem")).map_err(|e| anyhow::anyhow!(e))?,
    );
    let my_fp = identity.fingerprint().unwrap_or([0u8; 32]);
    tracing::info!(fp = %hex::encode(my_fp), "设备身份已就绪");

    let app_store = Arc::new(
        AppStore::open(&state_dir.join("husec.db")).map_err(|e| anyhow::anyhow!(e))?,
    );

    // 软件后端引擎
    let engine_cfg = EngineConfig {
        aaguid: {
            let mut a = [0u8; 16];
            a.copy_from_slice(&my_fp[..16]);
            a
        },
        rk_enabled: true,
        uv_enabled: true,
        transports: cfg.device_a.virtual_authenticator.transports.clone(),
        max_credentials: 100,
        require_uv_for_rk: false,
    };
    let engine = backends::sw::build_engine(
        engine_cfg,
        &cfg.device_a.software,
        &state_dir.join("authn.db"),
        &state_dir,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    tracing::info!("软件后端已就绪");

    // 策略引擎
    let policy = Arc::new(PolicyEngine::new(
        cfg.device_a.policy.clone(),
        cfg.device_a.active_backend,
    ));

    // 后端集合
    let mut backends: HashMap<BackendKind, Arc<dyn AuthenticatorBackend>> = HashMap::new();
    backends.insert(
        BackendKind::Software,
        Arc::new(husec_core::backend::LocalBackend::new(engine.clone())),
    );
    backends.insert(BackendKind::Hardware, Arc::new(HardwareBackend::new()));

    // 远程后端（取首个手动对端）
    let mut remote_backend: Option<Arc<RemoteBackend>> = None;
    if let Some(peer) = cfg.device_a.manual_peers.first().cloned() {
        match husec_core::transport::parse_endpoint(&peer.endpoint) {
            Ok((_host, addr)) => {
                let fp = peer.fingerprint().or_else(|| {
                    app_store
                        .get_pairing(&peer.id)
                        .ok()
                        .flatten()
                        .and_then(|p| husec_core::pairing::parse_fingerprint(&p.spki_sha256))
                });
                let rb = Arc::new(RemoteBackend::new(
                    identity.clone(),
                    addr,
                    peer.id.clone(),
                    fp,
                    cfg.device_a.tunnel.max_frame_payload,
                    std::time::Duration::from_secs(cfg.device_a.tunnel.connect_timeout_s),
                    std::time::Duration::from_secs(cfg.device_a.tunnel.approval_timeout_s + 10),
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
    let approver: Arc<dyn LocalApprover> = if cfg.device_a.approval.auto_approve {
        tracing::warn!("已启用 auto_approve：本地审批被跳过，仅限研发环境");
        Arc::new(AutoApprover {
            uv: cfg.device_a.approval.auto_approve_uv,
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
        cfg.device_a.virtual_authenticator.approval_keepalive_ms,
    ));

    let discovery = Arc::new(Discovery::start(
        &cfg.device_a.discovery.service_type,
        cfg.device_a.discovery.mdns_enabled,
    ));

    // 虚拟 HID 设备
    let uhid_path = cli
        .uhid
        .clone()
        .unwrap_or_else(|| cfg.device_a.virtual_authenticator.uhid_path.clone());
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
        started: Instant::now(),
        uhid_ready: device.is_some(),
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
        if device.is_some() { "已启用" } else { "不可用" },
        cli.socket.display()
    );

    tokio::signal::ctrl_c().await.ok();
    tracing::info!("收到退出信号，正在关闭");
    audit.write(&husec_core::audit::AuditEvent::new("local", "daemon_stop", "ok"));
    discovery.shutdown();
    Ok(())
}
