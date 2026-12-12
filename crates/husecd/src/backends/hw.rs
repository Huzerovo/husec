//! 本地物理认证器后端：hidraw + CTAPHID 客户端。
//!
//! 遵循 FR-HW-001 的"等价实现"：直接使用内核 hidraw 与标准 CTAPHID 协议，
//! 不经过任何中间库，保证隧道语义与原始 CTAP 帧一致。

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use husec_core::backend::AuthenticatorBackend;
use husec_core::backend::{BackendCaps, BoxFuture};
use husec_core::ctaphid::{self, cmd, Assembler, Push, BROADCAST_CID};
use husec_core::error::BackendError;
use husec_core::policy::BackendKind;

const OUR_NAME: &str = super::super::uhid::DEVICE_NAME;

#[derive(Debug, Clone)]
pub struct HidInfo {
    pub path: PathBuf,
    pub name: String,
    pub vendor: u16,
    pub product: u16,
}

impl HidInfo {
    pub fn is_ours(&self) -> bool {
        self.name.contains(OUR_NAME)
            || (self.vendor == crate::uhid::HUSEC_VID && self.product == crate::uhid::HUSEC_PID)
    }
}

pub fn list_hidraw() -> Vec<HidInfo> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/hidraw") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("hidraw") {
            continue;
        }
        let dev = entry.path().join("device");
        let uevent = std::fs::read_to_string(dev.join("uevent")).unwrap_or_default();
        let hid_name = uevent
            .lines()
            .find_map(|l| l.strip_prefix("HID_NAME="))
            .unwrap_or("")
            .trim()
            .to_string();
        let (vendor, product) = uevent
            .lines()
            .find_map(|l| l.strip_prefix("HID_ID="))
            .and_then(parse_hid_id)
            .unwrap_or((0, 0));
        out.push(HidInfo {
            path: PathBuf::from(format!("/dev/{name}")),
            name: hid_name,
            vendor,
            product,
        });
    }
    out
}

/// `HID_ID=0003:00001209:00000002`
fn parse_hid_id(line: &str) -> Option<(u16, u16)> {
    let parts: Vec<&str> = line.trim().split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let vendor = u32::from_str_radix(parts[1], 16).ok()? as u16;
    let product = u32::from_str_radix(parts[2], 16).ok()? as u16;
    Some((vendor, product))
}

pub struct HidDevice {
    file: File,
    pub info: HidInfo,
    pub cid: u32,
    assembler: Assembler,
}

impl HidDevice {
    /// 打开并完成 CTAPHID_INIT 探测；非 FIDO 设备返回 None。
    pub fn open(info: HidInfo) -> Option<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&info.path)
            .ok()?;
        let mut dev = Self {
            file,
            info,
            cid: 0,
            assembler: Assembler::new(),
        };
        let (nonce, cid) = dev.probe_init()?;
        let _ = nonce;
        dev.cid = cid;
        Some(dev)
    }

    fn probe_init(&mut self) -> Option<([u8; 8], u32)> {
        let mut nonce = [0u8; 8];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let packets = ctaphid::encode(BROADCAST_CID, cmd::INIT, &nonce).ok()?;
        for p in packets {
            self.write_packet(&p).ok()?;
        }
        let deadline = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline {
            let Some(report) = self.read_packet(50) else {
                continue;
            };
            if let Push::Message(msg) = self.assembler.push(&report) {
                if msg.cmd == cmd::INIT && msg.payload.len() >= 17 && msg.payload[..8] == nonce {
                    let cid = u32::from_be_bytes([
                        msg.payload[8],
                        msg.payload[9],
                        msg.payload[10],
                        msg.payload[11],
                    ]);
                    if msg.payload[12] != 2 {
                        return None;
                    }
                    return Some((nonce, cid));
                }
            }
        }
        None
    }

    fn write_packet(&mut self, packet: &[u8; 64]) -> io::Result<()> {
        use std::io::Write;
        (&self.file).write_all(packet)
    }

    fn read_packet(&mut self, timeout_ms: i32) -> Option<[u8; 64]> {
        let fd = self.file.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc <= 0 {
            return None;
        }
        let mut buf = [0u8; 64];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 64) };
        if n <= 0 {
            return None;
        }
        if (n as usize) < 7 {
            return None;
        }
        Some(buf)
    }

    /// 发送一个完整 CTAP2 请求，等待同通道响应。
    pub fn transaction(&mut self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let packets = ctaphid::encode(self.cid, cmd::CBOR, payload)
            .map_err(|e| format!("CTAPHID 编码失败: {e}"))?;
        for p in packets {
            self.write_packet(&p)
                .map_err(|e| format!("写入 HID 设备失败: {e}"))?;
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let Some(report) = self.read_packet(100) else {
                continue;
            };
            match self.assembler.push(&report) {
                Push::Message(msg) => {
                    if msg.cid != self.cid {
                        continue;
                    }
                    return match msg.cmd {
                        cmd::CBOR => Ok(msg.payload),
                        cmd::KEEPALIVE => continue,
                        cmd::ERROR => Err(format!(
                            "设备返回 CTAPHID 错误 0x{:02x}",
                            msg.payload.first().copied().unwrap_or(0)
                        )),
                        other => Err(format!("非预期 CTAPHID 命令 0x{other:02x}")),
                    };
                }
                Push::TooLarge { .. } => return Err("设备响应过大".into()),
                Push::InvalidSequence { .. } => return Err("设备响应分片序号错误".into()),
                _ => {}
            }
        }
        Err("设备响应超时".into())
    }

    pub fn cancel(&mut self) {
        if let Ok(packets) = ctaphid::encode(self.cid, cmd::CANCEL, &[]) {
            for p in packets {
                let _ = self.write_packet(&p);
            }
        }
    }
}

pub struct HardwareBackend {
    device: Mutex<Option<HidDevice>>,
    timeout: Duration,
}

impl HardwareBackend {
    pub fn new() -> Self {
        Self {
            device: Mutex::new(None),
            timeout: Duration::from_secs(30),
        }
    }

    fn ensure_device(&self) -> Result<(), BackendError> {
        let mut guard = self.device.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Ok(());
        }
        let candidates = list_hidraw();
        for info in candidates {
            if info.is_ours() {
                continue;
            }
            if let Some(dev) = HidDevice::open(info.clone()) {
                tracing::info!(path = %info.path.display(), name = %info.name, "已连接物理安全密钥");
                *guard = Some(dev);
                return Ok(());
            }
        }
        Err(BackendError::Unavailable("未找到物理安全密钥".into()))
    }

    /// 物理设备被拔出后清理句柄（FR-HW-004）。
    fn drop_device(&self) {
        let mut guard = self.device.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut dev) = guard.take() {
            dev.cancel();
        }
    }

    fn transact(&self, payload: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.ensure_device()?;
        let mut guard = self.device.lock().unwrap_or_else(|e| e.into_inner());
        let dev = guard
            .as_mut()
            .ok_or(BackendError::Unavailable("设备未就绪".into()))?;
        match dev.transaction(payload, self.timeout) {
            Ok(v) => Ok(v),
            Err(e) => {
                // 拔出或通信失败：清理会话
                if let Some(mut d) = guard.take() {
                    d.cancel();
                }
                Err(BackendError::Unavailable(e))
            }
        }
    }
}

impl Default for HardwareBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthenticatorBackend for HardwareBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Hardware
    }

    fn caps(&self) -> BackendCaps {
        BackendCaps {
            rk: true,
            uv: true,
            pin: true,
            transports: vec!["usb".into()],
        }
    }

    fn get_info(&self) -> BoxFuture<'_, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.transact(&[0x04]) })
    }

    fn handle_raw<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.transact(raw) })
    }

    fn make_credential<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.transact(raw) })
    }

    fn get_assertion<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move { self.transact(raw) })
    }

    fn cancel(&self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            self.drop_device();
            Ok(())
        })
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProbeDevice {
    pub path: String,
    pub vendor: u16,
    pub product: u16,
    pub name: String,
}

/// 供 selftest / devices 命令使用：列出可用物理设备。
pub fn probe_devices() -> Vec<ProbeDevice> {
    let mut out = Vec::new();
    for info in list_hidraw().into_iter().filter(|i| !i.is_ours()) {
        // 只有正确响应 CTAPHID_INIT 的设备才是 FIDO 认证器
        if HidDevice::open(info.clone()).is_none() {
            continue;
        }
        out.push(ProbeDevice {
            path: info.path.display().to_string(),
            vendor: info.vendor,
            product: info.product,
            name: info.name,
        });
    }
    out
}

/// 供测试/诊断：判断路径是否 hidraw。
pub fn is_hidraw(path: &Path) -> bool {
    path.to_string_lossy().starts_with("/dev/hidraw")
}
