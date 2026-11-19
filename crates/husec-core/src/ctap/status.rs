//! CTAP2.1 状态码。参考 CTAP 2.1 §6.3。

pub const CTAP1_ERR_SUCCESS: u8 = 0x00;
pub const CTAP1_ERR_INVALID_COMMAND: u8 = 0x01;
pub const CTAP1_ERR_INVALID_PARAMETER: u8 = 0x02;
pub const CTAP1_ERR_INVALID_LENGTH: u8 = 0x03;
pub const CTAP1_ERR_INVALID_SEQ: u8 = 0x04;
pub const CTAP1_ERR_TIMEOUT: u8 = 0x05;
pub const CTAP1_ERR_CHANNEL_BUSY: u8 = 0x06;
pub const CTAP1_ERR_LOCK_REQUIRED: u8 = 0x0A;
pub const CTAP1_ERR_INVALID_CHANNEL: u8 = 0x0B;
pub const CTAP1_ERR_OTHER: u8 = 0x7F;

pub const CTAP2_ERR_CBOR_UNEXPECTED_TYPE: u8 = 0x11;
pub const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
pub const CTAP2_ERR_MISSING_PARAMETER: u8 = 0x13;
pub const CTAP2_ERR_LIMIT_EXCEEDED: u8 = 0x14;
pub const CTAP2_ERR_UNSUPPORTED_EXTENSION: u8 = 0x15;
pub const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x16;
pub const CTAP2_ERR_PROCESSING: u8 = 0x19;
pub const CTAP2_ERR_INVALID_CREDENTIAL: u8 = 0x1A;
pub const CTAP2_ERR_USER_ACTION_PENDING: u8 = 0x1B;
pub const CTAP2_ERR_OPERATION_PENDING: u8 = 0x1C;
pub const CTAP2_ERR_NO_OPERATIONS: u8 = 0x1D;
pub const CTAP2_ERR_UNSUPPORTED_ALGORITHM: u8 = 0x1E;
pub const CTAP2_ERR_OPERATION_DENIED: u8 = 0x1F;
pub const CTAP2_ERR_KEY_STORE_FULL: u8 = 0x20;
pub const CTAP2_ERR_NOT_BUSY: u8 = 0x21;
pub const CTAP2_ERR_NO_OPERATION_PENDING: u8 = 0x22;
pub const CTAP2_ERR_UNSUPPORTED_OPTION: u8 = 0x23;
pub const CTAP2_ERR_INVALID_OPTION: u8 = 0x24;
pub const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x25;
pub const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x26;
pub const CTAP2_ERR_USER_ACTION_TIMEOUT: u8 = 0x27;
pub const CTAP2_ERR_NOT_ALLOWED: u8 = 0x28;
pub const CTAP2_ERR_PIN_INVALID: u8 = 0x29;
pub const CTAP2_ERR_PIN_BLOCKED: u8 = 0x2A;
pub const CTAP2_ERR_PIN_AUTH_INVALID: u8 = 0x2B;
pub const CTAP2_ERR_PIN_AUTH_BLOCKED: u8 = 0x2C;
pub const CTAP2_ERR_PIN_NOT_SET: u8 = 0x2D;
pub const CTAP2_ERR_PIN_REQUIRED: u8 = 0x2E;
pub const CTAP2_ERR_PIN_POLICY_VIOLATION: u8 = 0x2F;
pub const CTAP2_ERR_PIN_TOKEN_EXPIRED: u8 = 0x30;
pub const CTAP2_ERR_REQUEST_TOO_LARGE: u8 = 0x31;
pub const CTAP2_ERR_ACTION_TIMEOUT: u8 = 0x32;
pub const CTAP2_ERR_UP_REQUIRED: u8 = 0x33;
pub const CTAP2_ERR_UV_BLOCKED: u8 = 0x34;
pub const CTAP2_ERR_UNAUTHORIZED_PERMISSION: u8 = 0x36;
pub const CTAP2_ERR_OTHER: u8 = 0x7F;

/// CTAP2 命令字节。
pub mod cmd {
    pub const MAKE_CREDENTIAL: u8 = 0x01;
    pub const GET_ASSERTION: u8 = 0x02;
    pub const GET_INFO: u8 = 0x04;
    pub const CLIENT_PIN: u8 = 0x06;
    pub const RESET: u8 = 0x07;
    pub const CREDENTIAL_MANAGEMENT: u8 = 0x0A;
    pub const SELECTION: u8 = 0x0B;
    pub const LARGE_BLOBS: u8 = 0x0C;
    pub const CONFIG: u8 = 0x0D;

    pub fn is_supported(c: u8) -> bool {
        matches!(
            c,
            MAKE_CREDENTIAL | GET_ASSERTION | GET_INFO | CLIENT_PIN | RESET
        )
    }

    pub fn name(c: u8) -> &'static str {
        match c {
            MAKE_CREDENTIAL => "makeCredential",
            GET_ASSERTION => "getAssertion",
            GET_INFO => "getInfo",
            CLIENT_PIN => "clientPIN",
            RESET => "reset",
            CREDENTIAL_MANAGEMENT => "credentialManagement",
            SELECTION => "selection",
            LARGE_BLOBS => "largeBlobs",
            CONFIG => "authenticatorConfig",
            _ => "unknown",
        }
    }
}

/// 构造单字节状态响应。
pub fn status_only(code: u8) -> Vec<u8> {
    vec![code]
}

/// 命令执行结果：`Ok(响应字节)` / `Err(状态码)`。
pub type CtapResult = Result<Vec<u8>, u8>;
