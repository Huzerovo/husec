//! 后端统一接口（DESIGN.md §6.3）。
//!
//! 物理、软件、远程三者语义一致：输入/输出均为**原始 CTAP 字节**。
//! 接口为异步，因为远程后端需要网络等待；本地后端直接返回就绪 future。

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::authn::{OpContext, SoftwareAuthenticator};
use crate::error::BackendError;
use crate::policy::BackendKind;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Default)]
pub struct BackendCaps {
    pub rk: bool,
    pub uv: bool,
    pub pin: bool,
    pub transports: Vec<String>,
}

pub trait AuthenticatorBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    fn caps(&self) -> BackendCaps;
    fn get_info(&self) -> BoxFuture<'_, Result<Vec<u8>, BackendError>>;
    /// 原样转发任意 CTAP2 命令（最小集内）。
    fn handle_raw<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>>;
    fn make_credential<'a>(&'a self, raw: &'a [u8])
        -> BoxFuture<'a, Result<Vec<u8>, BackendError>>;
    fn get_assertion<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>>;
    fn cancel(&self) -> BoxFuture<'_, Result<(), BackendError>>;

    /// 每次操作前由虚拟认证器注入平台上下文（UP/UV 结果）。
    fn set_context(&self, _ctx: OpContext) {}

    /// 本地 UV 校验（软件后端用 PIN；硬件/远程后端由各自设备完成，返回 false）。
    fn verify_local_uv(&self, _pin: Option<&str>) -> bool {
        false
    }
}

/// 本地软件认证器后端（A 的 software 后端 / B 的引擎 / 测试 mock）。
pub struct LocalBackend {
    engine: Arc<SoftwareAuthenticator>,
    uv: AtomicBool,
    up: AtomicBool,
}

impl LocalBackend {
    pub fn new(engine: Arc<SoftwareAuthenticator>) -> Self {
        Self {
            engine,
            uv: AtomicBool::new(false),
            up: AtomicBool::new(true),
        }
    }

    pub fn engine(&self) -> &Arc<SoftwareAuthenticator> {
        &self.engine
    }

    fn ctx(&self) -> OpContext {
        OpContext {
            uv_granted: self.uv.load(Ordering::SeqCst),
            up_granted: self.up.load(Ordering::SeqCst),
        }
    }
}

impl AuthenticatorBackend for LocalBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Software
    }

    fn caps(&self) -> BackendCaps {
        let cfg = self.engine.config();
        BackendCaps {
            rk: cfg.rk_enabled,
            uv: cfg.uv_enabled,
            pin: true,
            transports: cfg.transports.clone(),
        }
    }

    fn get_info(&self) -> BoxFuture<'_, Result<Vec<u8>, BackendError>> {
        Box::pin(async move {
            // 走统一的 handle 路径，保证响应带有 CTAP2 状态字节
            Ok(self
                .engine
                .handle(&[crate::ctap::status::cmd::GET_INFO], &self.ctx()))
        })
    }

    fn make_credential<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { Ok(self.engine.handle(raw, &self.ctx())) })
    }

    fn handle_raw<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { Ok(self.engine.handle(raw, &self.ctx())) })
    }

    fn get_assertion<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { Ok(self.engine.handle(raw, &self.ctx())) })
    }

    fn cancel(&self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move { Ok(()) })
    }

    fn set_context(&self, ctx: OpContext) {
        self.uv.store(ctx.uv_granted, Ordering::SeqCst);
        self.up.store(ctx.up_granted, Ordering::SeqCst);
    }

    fn verify_local_uv(&self, pin: Option<&str>) -> bool {
        match pin {
            Some(p) => self.engine.verify_pin(p),
            None => false,
        }
    }
}
