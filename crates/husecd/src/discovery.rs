//! mDNS/DNS-SD 发现。
//!
//! 仅产出"候选"，任何结果都必须经过握手认证才可信任（FR-D-003、SR-010）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use husec_core::util::now_unix;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct Candidate {
    pub fullname: String,
    pub host: String,
    pub port: u16,
    pub ver: Option<String>,
    pub sid: Option<String>,
    pub caps: Option<String>,
    pub seen_at: u64,
}

pub struct Discovery {
    candidates: Arc<Mutex<HashMap<String, Candidate>>>,
    daemon: Option<ServiceDaemon>,
}

impl Discovery {
    pub fn start(service_type: &str, enabled: bool) -> Self {
        let candidates = Arc::new(Mutex::new(HashMap::new()));
        if !enabled {
            return Self {
                candidates,
                daemon: None,
            };
        }
        let daemon = match ServiceDaemon::new() {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "mDNS 守护启动失败，发现功能不可用");
                return Self {
                    candidates,
                    daemon: None,
                };
            }
        };
        let receiver = match daemon.browse(service_type) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "mDNS 浏览启动失败");
                return Self {
                    candidates,
                    daemon: Some(daemon),
                };
            }
        };
        let store = candidates.clone();
        std::thread::spawn(move || {
            while let Ok(event) = receiver.recv() {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let fullname = info.get_fullname().to_string();
                        let cand = Candidate {
                            fullname: fullname.clone(),
                            host: info.get_hostname().trim_end_matches('.').to_string(),
                            port: info.get_port(),
                            ver: info.get_property_val_str("ver").map(|s| s.to_string()),
                            sid: info.get_property_val_str("sid").map(|s| s.to_string()),
                            caps: info.get_property_val_str("caps").map(|s| s.to_string()),
                            seen_at: now_unix(),
                        };
                        tracing::debug!(%fullname, "发现候选设备");
                        if let Ok(mut map) = store.lock() {
                            map.insert(fullname, cand);
                        }
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        if let Ok(mut map) = store.lock() {
                            map.remove(&fullname);
                        }
                    }
                    _ => {}
                }
            }
        });
        // 让守护线程有启动时间，且不阻塞调用方。
        std::thread::sleep(Duration::from_millis(50));
        Self {
            candidates,
            daemon: Some(daemon),
        }
    }

    pub fn list(&self) -> Vec<Value> {
        let map = self.candidates.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<Value> = map
            .values()
            .map(|c| {
                json!({
                    "instance": c.fullname,
                    "host": c.host,
                    "port": c.port,
                    "ver": c.ver,
                    "sid": c.sid,
                    "caps": c.caps,
                    "seen_at": c.seen_at,
                    "trusted": false,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            a.get("instance")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("instance").and_then(|v| v.as_str()).unwrap_or(""))
        });
        out
    }

    pub fn shutdown(&self) {
        if let Some(d) = &self.daemon {
            let _ = d.shutdown();
        }
    }
}

/// 供远程认证端广播服务（TXT 仅含协议版本、实例 ID、能力位）。
pub struct Advertiser {
    daemon: Option<ServiceDaemon>,
    fullname: Option<String>,
}

impl Advertiser {
    pub fn start(
        service_type: &str,
        instance: &str,
        host: &str,
        port: u16,
        ver: u8,
        caps: u32,
    ) -> Result<Self, String> {
        let daemon = ServiceDaemon::new().map_err(|e| format!("mDNS 启动失败: {e}"))?;
        let sid = format!("{:016x}", rand::random::<u64>());
        let props: [(&str, &str); 3] = [
            ("ver", Box::leak(ver.to_string().into_boxed_str())),
            ("sid", Box::leak(sid.into_boxed_str())),
            ("caps", Box::leak(format!("{caps}").into_boxed_str())),
        ];
        let info = mdns_sd::ServiceInfo::new(service_type, instance, host, "", port, &props[..])
            .map_err(|e| format!("构造 mDNS 服务失败: {e}"))?
            .enable_addr_auto();
        let fullname = info.get_fullname().to_string();
        daemon
            .register(info)
            .map_err(|e| format!("注册 mDNS 服务失败: {e}"))?;
        Ok(Self {
            daemon: Some(daemon),
            fullname: Some(fullname),
        })
    }

    pub fn shutdown(&self) {
        if let Some(d) = &self.daemon {
            if let Some(f) = &self.fullname {
                let _ = d.unregister(f);
            }
            let _ = d.shutdown();
        }
    }
}
