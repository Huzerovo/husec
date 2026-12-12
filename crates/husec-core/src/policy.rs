//! 策略引擎（FR-P-001 ~ FR-P-005）。
//!
//! 单一活动认证器语义：策略决定"当前活动后端"，按 RP 的强制后端在无进行中操作时
//! 触发惰性切换；任何越权（远程建凭据、RP 禁用远程）都返回 `PolicyBlocked`。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

use crate::ctap::meta::{Operation, RequestMeta};
use crate::error::BackendError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Hardware,
    Software,
    Remote,
    Mock,
}

impl BackendKind {
    pub fn name(self) -> &'static str {
        match self {
            BackendKind::Hardware => "hardware",
            BackendKind::Software => "software",
            BackendKind::Remote => "remote",
            BackendKind::Mock => "mock",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hardware" | "hw" => Some(BackendKind::Hardware),
            "software" | "sw" => Some(BackendKind::Software),
            "remote" => Some(BackendKind::Remote),
            "mock" => Some(BackendKind::Mock),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpRule {
    #[serde(default = "yes")]
    pub allow_remote: bool,
    #[serde(default)]
    pub require_uv: bool,
    #[serde(default)]
    pub force_backend: Option<BackendKind>,
}

fn yes() -> bool {
    true
}

impl Default for RpRule {
    fn default() -> Self {
        Self {
            allow_remote: true,
            require_uv: false,
            force_backend: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default = "default_backend")]
    pub default_backend: BackendKind,
    #[serde(default = "default_order")]
    pub fallback_order: Vec<BackendKind>,
    /// FR-P-004：默认禁止把凭据创建到远程设备。
    #[serde(default)]
    pub allow_remote_create: bool,
    #[serde(default)]
    pub rp_rules: HashMap<String, RpRule>,
}

fn default_backend() -> BackendKind {
    BackendKind::Software
}

fn default_order() -> Vec<BackendKind> {
    vec![
        BackendKind::Remote,
        BackendKind::Software,
        BackendKind::Hardware,
    ]
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            default_backend: default_backend(),
            fallback_order: default_order(),
            allow_remote_create: false,
            rp_rules: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Selection {
    pub backend: BackendKind,
    /// 需要切换活动后端。
    pub switch: bool,
    pub require_uv: bool,
}

pub struct PolicyEngine {
    cfg: RwLock<PolicyConfig>,
    active: RwLock<BackendKind>,
    busy: AtomicBool,
}

impl PolicyEngine {
    pub fn new(cfg: PolicyConfig, active: BackendKind) -> Self {
        Self {
            cfg: RwLock::new(cfg),
            active: RwLock::new(active),
            busy: AtomicBool::new(false),
        }
    }

    pub fn active(&self) -> BackendKind {
        *self.active.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn config(&self) -> PolicyConfig {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn update_config(&self, cfg: PolicyConfig) {
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg;
    }

    pub fn set_busy(&self, busy: bool) {
        self.busy.store(busy, Ordering::SeqCst);
    }

    /// 显式切换活动后端（CLI 调用）。
    pub fn switch_active(&self, kind: BackendKind) -> Result<(), String> {
        if self.busy.load(Ordering::SeqCst) {
            return Err("存在进行中的认证操作，稍后再试".into());
        }
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = kind;
        Ok(())
    }

    pub fn rule_for(&self, rp_id: Option<&str>) -> RpRule {
        let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner());
        let Some(rp) = rp_id else {
            return RpRule::default();
        };
        for (pattern, rule) in &cfg.rp_rules {
            if rp.eq_ignore_ascii_case(pattern)
                || rp
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", pattern.to_ascii_lowercase()))
            {
                return rule.clone();
            }
        }
        RpRule::default()
    }

    /// 选择本次请求的后端。
    pub fn select(&self, meta: &RequestMeta) -> Result<Selection, BackendError> {
        let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        let active = self.active();
        let rule = self.rule_for(meta.rp_id.as_deref());
        let busy = self.busy.load(Ordering::SeqCst);

        let mut desired = rule.force_backend.unwrap_or(active);

        // RP 规则禁止远程
        if desired == BackendKind::Remote && !rule.allow_remote {
            if rule.force_backend == Some(BackendKind::Remote) {
                return Err(BackendError::Policy(format!(
                    "策略禁止 {} 使用远程后端",
                    meta.rp_id.as_deref().unwrap_or("(未知 RP)")
                )));
            }
            let Some(alt) = cfg
                .fallback_order
                .iter()
                .copied()
                .find(|k| *k != BackendKind::Remote)
            else {
                return Err(BackendError::Policy("策略禁止远程且无可用回退后端".into()));
            };
            desired = alt;
        }

        // FR-P-004：远程创建凭据必须显式授权
        if meta.operation == Operation::MakeCredential
            && desired == BackendKind::Remote
            && !cfg.allow_remote_create
        {
            return Err(BackendError::Policy(
                "尚未授权在远程设备创建凭据（policy.allow_remote_create = false）".into(),
            ));
        }

        let switch = desired != active;
        if switch && busy {
            return Err(BackendError::Policy(
                "需要切换认证器后端，但有进行中的操作".into(),
            ));
        }

        Ok(Selection {
            backend: desired,
            switch,
            require_uv: rule.require_uv || meta.uv_required,
        })
    }

    /// 应用切换（在 select 返回 switch=true 后调用）。
    pub fn commit_switch(&self, kind: BackendKind) {
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = kind;
    }
}
