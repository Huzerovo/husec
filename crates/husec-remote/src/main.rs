//! husec-remote：远程认证端的 Linux 调试实现（服务端 + TTY 审批）。
//!
//! 生产环境为 Android（Keystore + 生物识别）；本程序用于本机联调与自动化测试。

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use husec_core::audit::{AuditEvent, AuditLog};
use husec_core::authn::keystore::SoftwareKeyStore;
use husec_core::authn::store::AuthnDb;
use husec_core::authn::{EngineConfig, SoftwareAuthenticator};
use husec_core::config::RemoteConfig;
use husec_core::pairing::{short_fingerprint, PairingWindow};
use husec_core::proto::control::{caps, ApprovalMode};
use husec_core::store::AppStore;
use husec_core::transport::Identity;
use husec_core::tunnel::provider::{ApprovalOutcome, ApprovalProvider, ApprovalRequest};
use husec_core::tunnel::{serve_connection, ServerContext};

#[derive(Parser, Debug)]
#[command(
    name = "husec-remote",
    version,
    about = "RemoteFIDO 远程认证端（Linux 调试版）"
)]
struct Cli {
    #[arg(short, long, default_value = "/etc/husec/remote.yaml")]
    config: std::path::PathBuf,
    #[arg(long)]
    state_dir: Option<std::path::PathBuf>,
    #[arg(long)]
    listen: Option<String>,
    /// 启动后立即打开配对窗口
    #[arg(long)]
    pair: bool,
    #[arg(long, default_value = "info")]
    log_level: String,
}

impl Default for Cli {
    fn default() -> Self {
        Self {
            config: "/etc/husec/remote.yaml".into(),
            state_dir: None,
            listen: None,
            pair: false,
            log_level: "info".into(),
        }
    }
}

struct ConsoleState {
    pending: Mutex<Option<mpsc::Sender<String>>>,
    mode: Mutex<ApprovalMode>,
    pairing: Arc<PairingWindow>,
    engine: Arc<SoftwareAuthenticator>,
    quit: AtomicBool,
}

impl ConsoleState {
    fn ask(&self, prompt: &str, timeout: Duration) -> Option<String> {
        let (tx, rx) = mpsc::channel();
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(tx);
        }
        print!("{prompt}");
        std::io::stdout().flush().ok();
        let result = rx.recv_timeout(timeout).ok();
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        if result.is_none() {
            println!("（超时）");
        }
        result
    }

    fn mode(&self) -> ApprovalMode {
        *self.mode.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn print_help(&self) {
        println!(
            "命令：pair（打开配对窗口）| code（显示当前码）| close（关闭窗口）|\n\
             mode per_request|per_session|remember | status | quit"
        );
    }
}

/// 自动化测试用：全部放行（仅在环境变量 HUSEC_REMOTE_AUTO_APPROVE=1 时启用）。
struct AutoApprove;

impl ApprovalProvider for AutoApprove {
    fn approve(&self, req: &ApprovalRequest) -> ApprovalOutcome {
        tracing::warn!(rp = %req.rp_id, uv = req.uv_required, "自动放行（测试模式）");
        ApprovalOutcome::allowed(req.uv_required, true, ApprovalMode::PerRequest)
    }

    fn confirm_pairing(&self, _code: &str, _peer_id: &str, _fp: &[u8; 32]) -> bool {
        true
    }
}

struct TtyApprover {
    state: Arc<ConsoleState>,
}

impl ApprovalProvider for TtyApprover {
    fn approve(&self, req: &ApprovalRequest) -> ApprovalOutcome {
        let mode = self.state.mode();
        println!("\n=== 远程认证请求 ===");
        println!("  来源设备 : {}（{}）", req.peer_label, req.peer_id);
        println!("  RP ID    : {}", req.rp_id);
        println!("  操作     : {}", req.operation);
        println!(
            "  授权粒度 : {}    UV: {}",
            mode.name(),
            if req.uv_required {
                "需要"
            } else {
                "不需要"
            }
        );

        let timeout = req.timeout;
        let answer = if req.uv_required {
            let prompt = if self.state.engine.pin_set() {
                "请输入本机软件 PIN 以完成 UV（输入 n 拒绝）："
            } else {
                "未设置软件 PIN，无法完成 UV（输入 n 拒绝）："
            };
            match self.state.ask(prompt, timeout) {
                Some(line) => line,
                None => return ApprovalOutcome::denied(),
            }
        } else {
            match self.state.ask("允许本次操作？[y/N] ", timeout) {
                Some(line) => line,
                None => return ApprovalOutcome::denied(),
            }
        };

        if answer.trim().eq_ignore_ascii_case("n") || answer.trim().is_empty() {
            println!("已拒绝。");
            return ApprovalOutcome::denied();
        }
        if req.uv_required {
            if !self.state.engine.verify_pin(answer.trim()) {
                println!("PIN 错误，拒绝。");
                return ApprovalOutcome::denied();
            }
            println!("UV 已通过。");
            return ApprovalOutcome::allowed(true, true, mode);
        }
        if !answer.trim().eq_ignore_ascii_case("y") {
            println!("已拒绝。");
            return ApprovalOutcome::denied();
        }
        println!("已允许。");
        ApprovalOutcome::allowed(false, true, mode)
    }

    fn confirm_pairing(&self, code: &str, peer_id: &str, fp: &[u8; 32]) -> bool {
        println!("\n=== 配对请求 ===");
        println!("  对端标识 : {peer_id}");
        println!("  对端指纹 : {}", short_fingerprint(fp));
        println!("  配对码   : {code}");
        match self
            .state
            .ask("确认与上述设备配对？[y/N] ", Duration::from_secs(90))
        {
            Some(line) => {
                let ok = line.trim().eq_ignore_ascii_case("y");
                println!(
                    "{}",
                    if ok {
                        "配对已确认。"
                    } else {
                        "配对已拒绝。"
                    }
                );
                ok
            }
            None => false,
        }
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| cli.log_level.clone());
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(format!(
                "husec_remote={filter},husec_core={filter}"
            ))
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cfg = husec_core::config::load_remote(&cli.config).map_err(|e| anyhow::anyhow!("{e}"))?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run(cli, cfg))
}

async fn run(cli: Cli, cfg: RemoteConfig) -> anyhow::Result<()> {
    let state_dir = cli
        .state_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(&cfg.storage.state_dir));
    std::fs::create_dir_all(&state_dir).context("创建状态目录失败")?;
    let audit_dir = std::path::PathBuf::from(&cfg.storage.audit_dir);
    std::fs::create_dir_all(&audit_dir).context("创建审计目录失败")?;

    let audit = Arc::new(
        AuditLog::open(
            &audit_dir,
            cfg.storage.audit_max_bytes,
            cfg.storage.audit_retention_days,
        )
        .map_err(|e| anyhow::anyhow!(e))?,
    );

    let identity = Arc::new(
        Identity::load_or_create(std::path::Path::new(&cfg.identity))
            .or_else(|_| Identity::load_or_create(&state_dir.join("identity.pem")))
            .map_err(|e| anyhow::anyhow!(e))?,
    );
    let my_fp = identity.fingerprint().unwrap_or([0u8; 32]);

    let app_store =
        Arc::new(AppStore::open(&state_dir.join("remote.db")).map_err(|e| anyhow::anyhow!(e))?);

    let db = AuthnDb::open(&state_dir.join("authn.db")).map_err(|e| anyhow::anyhow!(e))?;
    let keys = Arc::new(SoftwareKeyStore::open(&state_dir).map_err(|e| anyhow::anyhow!(e))?);
    let engine_cfg = EngineConfig {
        aaguid: {
            let mut a = [0u8; 16];
            a.copy_from_slice(&my_fp[..16]);
            a
        },
        rk_enabled: cfg.backends.software.enabled,
        uv_enabled: true,
        transports: vec!["internal".into()],
        max_credentials: 100,
        require_uv_for_rk: false,
    };
    let engine = Arc::new(SoftwareAuthenticator::new(
        engine_cfg,
        Arc::new(db.credentials()),
        keys,
        Arc::new(db.pins()),
    ));

    let pairing = Arc::new(PairingWindow::new());
    let mode = match cfg.approval.mode.as_str() {
        "per_session" => ApprovalMode::PerSession,
        "remember" => ApprovalMode::Remember,
        _ => ApprovalMode::PerRequest,
    };
    let console = Arc::new(ConsoleState {
        pending: Mutex::new(None),
        mode: Mutex::new(mode),
        pairing: pairing.clone(),
        engine: engine.clone(),
        quit: AtomicBool::new(false),
    });

    // stdin 控制台
    {
        let state = console.clone();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                let line = line.trim().to_string();
                // 有待审批请求时优先当作答复
                {
                    let guard = state.pending.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(tx) = guard.as_ref() {
                        let _ = tx.send(line);
                        continue;
                    }
                }
                match line.as_str() {
                    "" => {}
                    "pair" => {
                        let code = state.pairing.open();
                        println!(
                            "配对窗口已打开（120 秒）：请在设备 A 输入配对码 {}   [code_id={}]",
                            code.code,
                            hex::encode(code.code_id)
                        );
                    }
                    "code" => match state.pairing.current() {
                        Some(c) => println!("当前配对码：{}", c.code),
                        None => println!("配对窗口未开启（输入 pair 开启）"),
                    },
                    "close" => {
                        state.pairing.close();
                        println!("配对窗口已关闭。");
                    }
                    "status" => {
                        println!(
                            "审批模式={}，配对窗口={}，PIN={}，凭据数={}",
                            state.mode().name(),
                            if state.pairing.is_open() {
                                "开启"
                            } else {
                                "关闭"
                            },
                            if state.engine.pin_set() {
                                "已设置"
                            } else {
                                "未设置"
                            },
                            state.engine.credentials().count().unwrap_or(0)
                        );
                    }
                    "quit" | "exit" => {
                        state.quit.store(true, Ordering::SeqCst);
                        std::process::exit(0);
                    }
                    other if other.starts_with("mode ") => {
                        let m = other.trim_start_matches("mode ").trim();
                        let parsed = match m {
                            "per_request" => Some(ApprovalMode::PerRequest),
                            "per_session" => Some(ApprovalMode::PerSession),
                            "remember" => Some(ApprovalMode::Remember),
                            _ => None,
                        };
                        match parsed {
                            Some(m) => {
                                *state.mode.lock().unwrap_or_else(|e| e.into_inner()) = m;
                                println!("审批模式已切换为 {}", m.name());
                            }
                            None => println!("未知模式；可选 per_request / per_session / remember"),
                        }
                    }
                    _ => state.print_help(),
                }
            }
        });
    }

    let approver: Arc<dyn ApprovalProvider> =
        if std::env::var("HUSEC_REMOTE_AUTO_APPROVE").as_deref() == Ok("1") {
            tracing::warn!("HUSEC_REMOTE_AUTO_APPROVE=1：自动审批，仅限测试");
            Arc::new(AutoApprove)
        } else {
            Arc::new(TtyApprover {
                state: console.clone(),
            })
        };

    let caps = caps::RESIDENT_KEY
        | caps::BUILTIN_UV
        | caps::CLIENT_PIN
        | caps::SOFTWARE_BACKEND
        | caps::APPROVAL_REMEMBER
        | caps::APPROVAL_PER_SESSION;

    let ctx = Arc::new(ServerContext {
        my_fp,
        authn: engine.clone(),
        store: app_store.clone(),
        audit: audit.clone(),
        approval: approver,
        pairing: pairing.clone(),
        caps,
        approval_mode: mode,
        approval_timeout: Duration::from_secs(cfg.approval.timeout_s),
        remember_ttl_s: cfg.approval.remember_ttl_s,
        max_frame_payload: cfg.max_frame_payload,
        idle_timeout: Duration::from_secs(cfg.idle_timeout_s),
        session_max: Duration::from_secs(43_200),
    });

    let listen_spec = cli.listen.clone().unwrap_or(cfg.listen.clone());
    let addr = husec_core::transport::parse_listen(&listen_spec).map_err(|e| anyhow::anyhow!(e))?;
    let endpoint = husec_core::transport::server_endpoint(
        &identity,
        addr,
        Duration::from_secs(cfg.idle_timeout_s),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // mDNS 广播（TXT 仅版本/实例/能力位）
    let advertiser = if cfg.discovery.mdns_enabled {
        let instance = format!("husec-remote-{:08x}", rand::random::<u32>());
        match husec_core::mdns::Advertiser::start(
            &cfg.discovery.service_type,
            &instance,
            "husec-remote.local.",
            addr.port(),
            husec_core::PROTO_VER,
            caps,
        ) {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::warn!(error = %e, "mDNS 广播失败");
                None
            }
        }
    } else {
        None
    };

    if cli.pair {
        let code = pairing.open();
        println!(
            "配对窗口已打开：请在设备 A 输入配对码 {}  （120 秒）",
            code.code
        );
    } else {
        println!("输入 pair 打开配对窗口；输入 status 查看状态。");
    }

    println!(
        "远程认证端已启动：监听 {}，指纹 {}",
        addr,
        short_fingerprint(&my_fp)
    );
    audit.write(&AuditEvent::new("remote->local", "server_start", "ok"));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            accepted = endpoint.accept() => {
                let Some(conn) = accepted else { break };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = conn.await {
                        let peer = conn.remote_address();
                        tracing::info!(%peer, "接受连接");
                        if let Err(e) = serve_connection(conn, ctx).await {
                            tracing::debug!(error = %e, "连接处理结束");
                        }
                    }
                });
            }
        }
    }

    audit.write(&AuditEvent::new("remote->local", "server_stop", "ok"));
    if let Some(a) = advertiser {
        a.shutdown();
    }
    endpoint.close(0u32.into(), b"shutdown");
    Ok(())
}
