//! mDNS/DNS-SD 广播（远程认证端）。
//!
//! TXT 记录只包含协议版本、实例 ID、能力位（FR-D-002），不含任何用户/设备身份信息。

use mdns_sd::{ServiceDaemon, ServiceInfo};

pub struct Advertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl Advertiser {
    /// `host` 需以 `.` 结尾，例如 `husec-remote.local.`。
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
        let ver_s = ver.to_string();
        let caps_s = format!("{caps}");
        let props: [(&str, &str); 3] = [("ver", &ver_s), ("sid", &sid), ("caps", &caps_s)];
        let info = ServiceInfo::new(service_type, instance, host, "", port, &props[..])
            .map_err(|e| format!("构造 mDNS 服务失败: {e}"))?
            .enable_addr_auto();
        let fullname = info.get_fullname().to_string();
        daemon
            .register(info)
            .map_err(|e| format!("注册 mDNS 服务失败: {e}"))?;
        Ok(Self { daemon, fullname })
    }

    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    pub fn shutdown(&self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}
