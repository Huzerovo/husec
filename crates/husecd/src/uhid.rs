//! `/dev/uhid` 虚拟 HID 设备。
//!
//! 通过内核 `uhid` 创建标准 FIDO HID 设备（用法页 `0xF1D0`），
//! 浏览器与 libfido2 会把它当作真实安全密钥（表现为 `/dev/hidrawN`）。

use std::fs::{File, OpenOptions};
use std::sync::Arc;
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;

pub const UHID_DESTROY: u32 = 0x01;
pub const UHID_START: u32 = 0x02;
pub const UHID_STOP: u32 = 0x03;
pub const UHID_OPEN: u32 = 0x04;
pub const UHID_CLOSE: u32 = 0x05;
pub const UHID_OUTPUT: u32 = 0x06;
pub const UHID_GET_REPORT: u32 = 0x09;
pub const UHID_GET_REPORT_REPLY: u32 = 0x0a;
pub const UHID_CREATE2: u32 = 0x0b;
pub const UHID_INPUT2: u32 = 0x0c;
pub const UHID_SET_REPORT: u32 = 0x0d;

pub const BUS_USB: u16 = 0x03;
/// 自用 VID/PID：物理后端据此排除自身，避免回环。
pub const HUSEC_VID: u16 = 0x1209;
pub const HUSEC_PID: u16 = 0x0002;
pub const DEVICE_NAME: &str = "husec-virtual-authenticator";

const EVENT_SIZE: usize = 4380;
const REPORT_SIZE: usize = 64;

/// FIDO HID 报告描述符（64 字节输入/输出）。
const REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (U2F HID Authenticator Device)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data,Var,Abs)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data,Var,Abs)
    0xC0, // End Collection
];

#[derive(Debug)]
pub enum UhidEvent {
    Start,
    Stop,
    Open,
    Close,
    Output(Vec<u8>),
    GetReport { id: u32, rnum: u8, rtype: u8 },
    SetReport { id: u32, rnum: u8, rtype: u8, data: Vec<u8> },
    Destroy,
    Other(u32),
}

pub struct UhidDevice {
    file: Arc<File>,
    pub path: String,
}

impl UhidDevice {
    pub fn create(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let dev = Self {
            file: Arc::new(file),
            path: path.to_string(),
        };
        dev.send_create()?;
        Ok(dev)
    }

    fn send_create(&self) -> io::Result<()> {
        let mut buf = vec![0u8; EVENT_SIZE];
        buf[0..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());
        let union_off = 4usize;
        // name[128]
        let name = DEVICE_NAME.as_bytes();
        let n = name.len().min(127);
        buf[union_off..union_off + n].copy_from_slice(&name[..n]);
        // phys[64] @ +128, uniq[64] @ +192 — 置零
        let rd_size_off = union_off + 256;
        buf[rd_size_off..rd_size_off + 2]
            .copy_from_slice(&(REPORT_DESCRIPTOR.len() as u16).to_ne_bytes());
        let bus_off = union_off + 258;
        buf[bus_off..bus_off + 2].copy_from_slice(&BUS_USB.to_ne_bytes());
        let vendor_off = union_off + 260;
        buf[vendor_off..vendor_off + 4].copy_from_slice(&(HUSEC_VID as u32).to_ne_bytes());
        let product_off = union_off + 264;
        buf[product_off..product_off + 4].copy_from_slice(&(HUSEC_PID as u32).to_ne_bytes());
        let version_off = union_off + 268;
        buf[version_off..version_off + 4].copy_from_slice(&1u32.to_ne_bytes());
        let country_off = union_off + 272;
        buf[country_off..country_off + 4].copy_from_slice(&0u32.to_ne_bytes());
        let rd_off = union_off + 276;
        buf[rd_off..rd_off + REPORT_DESCRIPTOR.len()].copy_from_slice(&REPORT_DESCRIPTOR);

        let mut f: &File = &self.file;
        f.write_all(&buf)?;
        Ok(())
    }

    /// 向浏览器发送一个 64 字节输入报告。
    pub fn send_input(&self, report: &[u8]) -> io::Result<()> {
        let mut buf = vec![0u8; EVENT_SIZE];
        buf[0..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
        let size_off = 4usize;
        let n = report.len().min(REPORT_SIZE);
        buf[size_off..size_off + 2].copy_from_slice(&(n as u16).to_ne_bytes());
        buf[size_off + 2..size_off + 2 + n].copy_from_slice(&report[..n]);
        let mut f: &File = &self.file;
        f.write_all(&buf)
    }

    pub fn reply_get_report(&self, id: u32, data: &[u8]) -> io::Result<()> {
        let mut buf = vec![0u8; EVENT_SIZE];
        buf[0..4].copy_from_slice(&UHID_GET_REPORT_REPLY.to_ne_bytes());
        buf[4..8].copy_from_slice(&id.to_ne_bytes());
        buf[8..10].copy_from_slice(&0u16.to_ne_bytes()); // err
        buf[10..12].copy_from_slice(&(data.len() as u16).to_ne_bytes());
        buf[12..12 + data.len()].copy_from_slice(data);
        let mut f: &File = &self.file;
        f.write_all(&buf)
    }

    pub fn read_event(&self) -> io::Result<Option<UhidEvent>> {
        let mut buf = vec![0u8; EVENT_SIZE];
        let mut file: &File = &self.file;
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(e) => return Err(e),
        };
        if n < 4 {
            return Ok(None);
        }
        let typ = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let ev = match typ {
            UHID_START => UhidEvent::Start,
            UHID_STOP => UhidEvent::Stop,
            UHID_OPEN => UhidEvent::Open,
            UHID_CLOSE => UhidEvent::Close,
            UHID_DESTROY => UhidEvent::Destroy,
            UHID_OUTPUT => {
                let raw_size = u16::from_ne_bytes([buf[4 + 4096], buf[5 + 4096]]) as usize;
                let size = raw_size.min(4096);
                // hidraw 客户端可能写入 65 字节（首字节为 report id 0），需要剥离。
                let data = if size > REPORT_SIZE {
                    buf[4 + (size - REPORT_SIZE)..4 + size].to_vec()
                } else {
                    buf[4..4 + size].to_vec()
                };
                UhidEvent::Output(data)
            }
            UHID_GET_REPORT => {
                let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
                UhidEvent::GetReport {
                    id,
                    rnum: buf[8],
                    rtype: buf[9],
                }
            }
            UHID_SET_REPORT => {
                let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let size = u16::from_ne_bytes([buf[10], buf[11]]) as usize;
                let size = size.min(4096);
                UhidEvent::SetReport {
                    id,
                    rnum: buf[8],
                    rtype: buf[9],
                    data: buf[12..12 + size].to_vec(),
                }
            }
            other => UhidEvent::Other(other),
        };
        Ok(Some(ev))
    }

    pub fn fd(&self) -> i32 {
        self.file.as_raw_fd()
    }
}

impl Drop for UhidDevice {
    fn drop(&mut self) {
        let mut buf = vec![0u8; EVENT_SIZE];
        buf[0..4].copy_from_slice(&UHID_DESTROY.to_ne_bytes());
        let mut f: &File = &self.file;
        let _ = f.write_all(&buf);
    }
}
