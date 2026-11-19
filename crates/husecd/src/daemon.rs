//! 守护进程共享状态与控制面操作。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use husec_core::audit::{AuditEvent, AuditLog};
use husec_core::config::AConfig;
use husec_core::policy::{BackendKind, PolicyConfig};
use husec_core::store::{AppStore, Pairing};
use husec_core::transport::Identity;
use husec_core::util::now_unix;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::backends::remote::RemoteBackend;
use crate::discovery::Discovery;
use crate::va::{ApprovalHub, VirtualAuthenticator};

pub struct Daemon {
    pub cfg: AConfig,
    pub config_path: PathBuf,
    pub identity: Arc<Identity>,
    pub va: Arc<VirtualAuthenticator>,
    pub policy: Arc<PolicyEngineRef>,
    pub store: Arc<AppStore>,
    pub audit: Arc<AuditLog>,
    pub hub: Arc<ApprovalHub>,
    pub discovery: Arc<Discovery>,
    pub input_tx: mpsc::UnboundedSender<Vec<[u8; 64]>>,
    pub remote: Option<Arc<RemoteBackend>>,
    pub started: Instant,
    pub uhid_ready: bool,
}

pub type PolicyEngineRef = husec_core::policy::PolicyEngine;

impl Daemon {
    pub fn status(&self) -> Value {
        let pairings = self.store.pairing_count().unwrap_or(0);
        json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_s": self.started.elapsed().as_secs(),
            "active_backend": self.policy.active().name(),
            "uhid_ready": self.uhid_ready,
            "virtual_authenticator": self.cfg.device_a.virtual_authenticator.enabled,
            "peer_id": self.cfg.device_a.manual_peers.first().map(|p| p.id.clone()),
            "pairings": pairings,
            "pending_approvals": self.hub.pending(),
            "remote_session": self.remote.is_some(),
            "policy": {
                "allow_remote_create": self.policy.config().allow_remote_create,
                "fallback_order": self.policy.config().fallback_order.iter().map(|b| b.name()).collect::<Vec<_>>(),
            },
            "identity_fp": hex::encode(self.identity.fingerprint().unwrap_or([0u8; 32])),
        })
    }

    pub fn backends(&self) -> Value {
        let avail: Vec<&str> = self
            .policy
            .config()
            .fallback_order
            .iter()
            .map(|b| b.name())
            .collect();
        json!({
            "ok": true,
            "active": self.policy.active().name(),
            "configured": avail,
            "allowed_remote_create": self.policy.config().allow_remote_create,
        })
    }

    pub fn switch(&self, kind: &str) -> Value {
        let Some(kind) = BackendKind::parse(kind) else {
            return json!({"ok": false, "error": "未知后端"});
        };
        match self.policy.switch_active(kind) {
            Ok(()) => {
                self.audit.write(
                    &AuditEvent::new("local", "backend_switch", "ok").approval(kind.name()),
                );
                if let Some(remote) = &self.remote {
                    let rt = tokio::runtime::Handle::current();
                    let remote = remote.clone();
                    rt.spawn(async move { remote.invalidate().await });
                }
                json!({"ok": true, "active": kind.name()})
            }
            Err(e) => json!({"ok": false, "error": e}),
        }
    }

    pub fn policy_show(&self) -> Value {
        let cfg = self.policy.config();
        json!({
            "ok": true,
            "active": self.policy.active().name(),
            "default_backend": cfg.default_backend.name(),
            "fallback_order": cfg.fallback_order.iter().map(|b| b.name()).collect::<Vec<_>>(),
            "allow_remote_create": cfg.allow_remote_create,
            "rp_rules": cfg.rp_rules,
        })
    }

    pub fn policy_set(&self, patch: &Value) -> Value {
        let mut cfg: PolicyConfig = self.policy.config();
        if let Some(v) = patch.get("allow_remote_create").and_then(|v| v.as_bool()) {
            cfg.allow_remote_create = v;
        }
        if let Some(v) = patch.get("default_backend").and_then(|v| v.as_str()) {
            match BackendKind::parse(v) {
                Some(k) => cfg.default_backend = k,
                None => return json!({"ok": false, "error": "未知后端"}),
            }
        }
        if let Some(rules) = patch.get("rp_rules") {
            match serde_json::from_value(rules.clone()) {
                Ok(r) => cfg.rp_rules = r,
                Err(e) => return json!({"ok": false, "error": format!("RP 规则非法: {e}")}),
            }
        }
        self.policy.update_config(cfg.clone());
        self.audit
            .write(&AuditEvent::new("local", "policy_set", "ok"));
        json!({"ok": true, "policy": {
            "allow_remote_create": cfg.allow_remote_create,
            "default_backend": cfg.default_backend.name(),
        }})
    }

    pub fn peers(&self) -> Value {
        let list = self.store.list_pairings().unwrap_or_default();
        json!({
            "ok": true,
            "peers": list.iter().map(|p| json!({
                "peer_id": p.peer_id,
                "label": p.label,
                "fp": p.spki_sha256,
                "short_fp": p.spki_sha256.chars().take(16).collect::<String>(),
                "created_at": p.created_at,
                "last_seen": p.last_seen,
                "approval_default": p.approval_default,
            })).collect::<Vec<_>>(),
        })
    }

    pub fn revoke(&self, peer_id: &str) -> Value {
        match self.store.revoke_pairing(peer_id) {
            Ok(true) => {
                self.audit
                    .write(&AuditEvent::new("local", "pairing_revoke", "ok").peer(peer_id));
                if let Some(remote) = &self.remote {
                    let rt = tokio::runtime::Handle::current();
                    let remote = remote.clone();
                    rt.spawn(async move { remote.invalidate().await });
                }
                json!({"ok": true})
            }
            Ok(false) => json!({"ok": false, "error": "未找到该配对"}),
            Err(e) => json!({"ok": false, "error": e}),
        }
    }

    /// A 侧配对：使用 B 屏幕上的 6 位码。
    pub async fn pair(
        &self,
        endpoint: &str,
        code: &str,
        peer_id: &str,
        label: &str,
    ) -> Value {
        let (host, addr) = match husec_core::transport::parse_endpoint(endpoint) {
            Ok(v) => v,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let _ = host;
        match husec_core::tunnel::pair(
            &self.identity,
            addr,
            code,
            peer_id,
            label,
            std::time::Duration::from_secs(120),
        )
        .await
        {
            Ok(outcome) => {
                let pairing = Pairing {
                    peer_id: outcome.peer_id.clone(),
                    spki_sha256: hex::encode(outcome.peer_fp),
                    label: outcome.label.clone(),
                    created_at: now_unix(),
                    last_seen: now_unix(),
                    approval_default: "per_request".into(),
                };
                if let Err(e) = self.store.upsert_pairing(&pairing) {
                    return json!({"ok": false, "error": e});
                }
                if let Some(remote) = &self.remote {
                    remote.update_peer(addr, outcome.peer_fp).await;
                }
                self.audit
                    .write(&AuditEvent::new("local", "pairing", "success").peer(&outcome.peer_id));
                json!({
                    "ok": true,
                    "peer_id": outcome.peer_id,
                    "fp": hex::encode(outcome.peer_fp),
                    "short_fp": husec_core::pairing::short_fingerprint(&outcome.peer_fp),
                })
            }
            Err(e) => {
                self.audit.write(
                    &AuditEvent::new("local", "pairing", "failed")
                        .err(e.code()),
                );
                json!({"ok": false, "error": format!("{e}（{}）", e.name())})
            }
        }
    }

    pub fn approve_list(&self) -> Value {
        json!({"ok": true, "pending": self.hub.pending()})
    }

    pub fn approve(&self, id: u64, allow: bool, pin: Option<String>) -> Value {
        let ok = match pin {
            Some(p) => self.hub.resolve_with_pin(id, allow, Some(p)),
            None => self.hub.resolve(id, allow),
        };
        if ok {
            self.audit.write(
                &AuditEvent::new("local", "approval", if allow { "allowed" } else { "denied" }),
            );
        }
        json!({"ok": ok, "error": if ok { None } else { Some("未找到待审批请求") }})
    }

    pub async fn selftest(&self) -> Value {
        let mut results: Vec<Value> = Vec::new();

        // 1) getInfo 往返
        let info = self.va.selftest(&[0x04]).await;
        let info_ok = info.first().copied() == Some(0x00);
        results.push(json!({
            "name": "getInfo",
            "ok": info_ok,
            "len": info.len(),
            "head": hex::encode(&info[..info.len().min(8)]),
        }));

        // 2) CTAPHID 通道编解码
        let packets = husec_core::ctaphid::encode(0x0100_0001, 0x90, &[0x04]).unwrap_or_default();
        results.push(json!({"name": "ctaphid_encode", "ok": packets.len() == 1}));

        // 3) 序号校验
        let mut seq = husec_core::proto::SeqRecv::new();
        let seq_ok = seq.check(0).is_ok() && seq.check(1).is_ok() && seq.check(0).is_err();
        results.push(json!({"name": "seq_window", "ok": seq_ok}));

        // 4) 物理设备探测
        let devices = crate::backends::hw::probe_devices();
        results.push(json!({
            "name": "hardware_devices",
            "ok": true,
            "count": devices.len(),
            "devices": devices,
        }));

        let all_ok = results
            .iter()
            .all(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false));
        json!({"ok": all_ok, "checks": results})
    }

    pub fn audit_tail(&self, n: usize) -> Value {
        let dir = &self.cfg.device_a.storage.audit_dir;
        let Ok(entries) = std::fs::read_dir(dir) else {
            return json!({"ok": true, "lines": Vec::<String>::new()});
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        let Some(last) = files.last() else {
            return json!({"ok": true, "lines": Vec::<String>::new()});
        };
        let text = std::fs::read_to_string(last).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(n);
        json!({"ok": true, "file": last.display().to_string(), "lines": lines[start..]})
    }

    pub fn devices(&self) -> Value {
        let devices = crate::backends::hw::probe_devices();
        json!({"ok": true, "devices": devices, "count": devices.len()})
    }

    pub fn discovery(&self) -> Value {
        json!({"ok": true, "candidates": self.discovery.list()})
    }

    pub fn endpoint_of(&self, peer_id: &str) -> Option<(String, SocketAddr)> {
        self.cfg
            .device_a
            .manual_peers
            .iter()
            .find(|p| p.id == peer_id)
            .and_then(|p| {
                husec_core::transport::parse_endpoint(&p.endpoint)
                    .ok()
                    .map(|(h, a)| (h, a))
            })
    }

    pub fn add_manual_peer(&mut self, peer: husec_core::config::ManualPeer) {
        self.cfg.device_a.manual_peers.push(peer);
    }
}
