//! `/dev/uhid` 虚拟 HID 设备。
//!
//! 通过内核 `uhid` 创建标准 FIDO HID 设备（用法页 `0xF1D0`），
//! 浏览器与 libfido2 会把它当作真实安全密钥（表现为 `/dev/hidrawN`）。
//!
//! 事件的字节布局由 `uhid-virt` 的安全编解码器处理；本模块只负责设备参数、
//! 事件语义映射，以及与既有 `hid.rs` 的 64 字节报文对接。

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

use uhid_virt::{
    Bus, CreateParams, InputEvent, OutputEvent, ReportType, StreamError, UHID_EVENT_SIZE,
};

/// 自用 VID/PID：物理后端据此排除自身，避免回环。
pub const HUSEC_VID: u16 = 0x1209;
pub const HUSEC_PID: u16 = 0x0002;
pub const DEVICE_NAME: &str = "husec-virtual-authenticator";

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
    GetReport {
        id: u32,
        rnum: u8,
        rtype: u8,
    },
    SetReport {
        id: u32,
        rnum: u8,
        rtype: u8,
        data: Vec<u8>,
    },
    Destroy,
}

pub struct UhidDevice {
    file: File,
    pub path: String,
}

impl UhidDevice {
    pub fn create(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut dev = Self {
            file,
            path: path.to_string(),
        };
        dev.send_event(InputEvent::Create(CreateParams {
            name: DEVICE_NAME.to_string(),
            phys: "husec/virtual".to_string(),
            uniq: "husec-virtual-0001".to_string(),
            bus: Bus::USB,
            vendor: HUSEC_VID as u32,
            product: HUSEC_PID as u32,
            version: 1,
            country: 0,
            rd_data: REPORT_DESCRIPTOR.to_vec(),
        }))?;
        Ok(dev)
    }

    /// 向浏览器发送一个 64 字节输入报告。
    pub fn send_input(&self, report: &[u8]) -> io::Result<()> {
        let n = report.len().min(REPORT_SIZE);
        // 无 report ID：内核直接使用 64 字节报文。
        let event: [u8; UHID_EVENT_SIZE] = InputEvent::Input { data: &report[..n] }.into();
        (&self.file).write_all(&event)
    }

    pub fn reply_get_report(&self, id: u32, data: &[u8]) -> io::Result<()> {
        let event: [u8; UHID_EVENT_SIZE] = InputEvent::GetReportReply {
            id,
            err: 0,
            data: data.to_vec(),
        }
        .into();
        (&self.file).write_all(&event)
    }

    /// 阻塞等待一个内核事件（读取线程专用）。
    pub fn read_event(&self) -> io::Result<Option<UhidEvent>> {
        let mut buf = [0u8; UHID_EVENT_SIZE];
        let mut file = &self.file;
        match file.read_exact(&mut buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(e) => return Err(e),
        }
        match OutputEvent::try_from(buf) {
            Ok(ev) => Ok(Some(map_event(ev))),
            // 新内核事件类型：忽略，继续处理后续事件。
            Err(StreamError::UnknownEventType(_)) => Ok(None),
            Err(StreamError::Io(e)) => Err(e),
        }
    }

    fn send_event(&mut self, event: InputEvent<'_>) -> io::Result<()> {
        let bytes: [u8; UHID_EVENT_SIZE] = event.into();
        self.file.write_all(&bytes)
    }
}

impl Drop for UhidDevice {
    fn drop(&mut self) {
        let _ = self.send_event(InputEvent::Destroy);
    }
}

fn map_event(ev: OutputEvent) -> UhidEvent {
    match ev {
        OutputEvent::Start { .. } => UhidEvent::Start,
        OutputEvent::Stop => UhidEvent::Stop,
        OutputEvent::Open => UhidEvent::Open,
        OutputEvent::Close => UhidEvent::Close,
        OutputEvent::Output { data } => UhidEvent::Output(normalize_output(data)),
        OutputEvent::GetReport {
            id,
            report_number,
            report_type,
        } => UhidEvent::GetReport {
            id,
            rnum: report_number,
            rtype: report_type_code(report_type),
        },
        OutputEvent::SetReport {
            id,
            report_number,
            report_type,
            data,
        } => UhidEvent::SetReport {
            id,
            rnum: report_number,
            rtype: report_type_code(report_type),
            data,
        },
    }
}

/// hidraw 客户端可能写入 65 字节（首字节为 report id 0），统一裁成 64 字节报文。
fn normalize_output(data: Vec<u8>) -> Vec<u8> {
    if data.len() > REPORT_SIZE {
        data[data.len() - REPORT_SIZE..].to_vec()
    } else {
        data
    }
}

/// 还原内核 `hid_report_type` 数值（HID_INPUT=0 / HID_OUTPUT=1 / HID_FEATURE=2）。
///
/// 注意：`uhid-virt` 内部用 `transmute` 把内核 rtype 转成 `ReportType`，
/// 其枚举判别值（Feature=0 / Output=1 / Input=2）与内核顺序并不一致，
/// 因此这里按变体反推内核值，而不是直接使用判别值。
fn report_type_code(t: ReportType) -> u8 {
    match t {
        ReportType::Feature => 0,
        ReportType::Output => 1,
        ReportType::Input => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 报告描述符必须是 FIDO 用法页，且以 Collection 开始、End Collection 结束。
    #[test]
    fn fido_report_descriptor_shape() {
        assert_eq!(&REPORT_DESCRIPTOR[0..3], &[0x06, 0xD0, 0xF1]);
        assert_eq!(REPORT_DESCRIPTOR[3], 0x09);
        assert_eq!(REPORT_DESCRIPTOR[4], 0x01);
        assert_eq!(*REPORT_DESCRIPTOR.last().unwrap(), 0xC0);
    }

    #[test]
    fn output_report_with_id_is_trimmed() {
        let mut data = vec![0u8];
        data.extend_from_slice(&[7u8; 64]);
        let out = normalize_output(data);
        assert_eq!(out, vec![7u8; 64]);
    }
}
