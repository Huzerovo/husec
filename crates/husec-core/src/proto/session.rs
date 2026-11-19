//! 序号状态机（PROTOCOL.md §6）。

use crate::error::TunnelError;

#[derive(Debug, Clone)]
pub struct SeqSend {
    next: u64,
}

impl Default for SeqSend {
    fn default() -> Self {
        Self::new()
    }
}

impl SeqSend {
    pub fn new() -> Self {
        Self { next: 0 }
    }

    /// 从指定序号开始（服务端在握手帧之后使用）。
    pub fn new_of(next: u64) -> Self {
        Self { next }
    }

    pub fn take(&mut self) -> u64 {
        let s = self.next;
        self.next = self.next.wrapping_add(1);
        s
    }

    pub fn peek(&self) -> u64 {
        self.next
    }
}

/// 接收端序号校验：必须严格 `last + 1`。
#[derive(Debug, Clone)]
pub struct SeqRecv {
    last: Option<u64>,
}

impl Default for SeqRecv {
    fn default() -> Self {
        Self::new()
    }
}

impl SeqRecv {
    pub fn new() -> Self {
        Self { last: None }
    }

    pub fn check(&mut self, seq: u64) -> Result<(), TunnelError> {
        match self.last {
            None => {
                if seq != 0 {
                    return Err(TunnelError::SeqGap);
                }
            }
            Some(prev) => {
                if seq <= prev {
                    return Err(TunnelError::ReplayDetected);
                }
                if seq != prev + 1 {
                    return Err(TunnelError::SeqGap);
                }
            }
        }
        self.last = Some(seq);
        Ok(())
    }

    pub fn last(&self) -> Option<u64> {
        self.last
    }
}
