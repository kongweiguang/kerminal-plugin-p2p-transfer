//! 有界控制帧协议与消息定义（ALPN: `kerminal/p2p-transfer/1`）。
//! @author kongweiguang
//!
//! 所有控制消息均以 4 字节大端长度前缀 + UTF-8 JSON 编码，严格施加单帧大小上限，
//! 防止恶意对端通过超大长度前缀耗尽内存。

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    config::{
        MAX_CONTROL_FRAME_BYTES, MAX_DIR_ENTRIES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, PROTOCOL_VERSION,
    },
    error::{AppError, AppResult, ErrorCode},
    path::{RelativePath, validate_segment},
};

/// 清单中的单个文件条目（仅携带安全相对路径与预期字节数）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WireFileEntry {
    pub path: String,
    pub size: u64,
}

/// 发送端向接收端宣告的传输清单，供接收方在落盘前预览并确认。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransferManifest {
    pub version: u8,
    pub root_name: String,
    pub is_dir: bool,
    pub total_files: usize,
    pub total_bytes: u64,
    pub files: Vec<WireFileEntry>,
}

impl TransferManifest {
    /// 接收端校验清单合法性：验证版本、根名称、逐条相对路径、条目数与总大小一致性。
    pub fn validate(&self) -> AppResult<Vec<(RelativePath, u64)>> {
        if self.version != PROTOCOL_VERSION {
            return Err(AppError::new(
                ErrorCode::ProtocolError,
                "unsupported protocol version",
            ));
        }
        validate_segment(&self.root_name)?;
        if self.files.is_empty()
            || self.files.len() > MAX_DIR_ENTRIES
            || self.files.len() != self.total_files
        {
            return Err(AppError::new(
                ErrorCode::ProtocolError,
                "invalid manifest file count",
            ));
        }
        if !self.is_dir && self.files.len() != 1 {
            return Err(AppError::new(
                ErrorCode::ProtocolError,
                "single-file manifest must contain exactly one entry",
            ));
        }
        let mut parsed = Vec::with_capacity(self.files.len());
        let mut sum = 0u64;
        for entry in &self.files {
            if entry.size > MAX_FILE_BYTES {
                return Err(AppError::new(ErrorCode::TooLarge, "file too large"));
            }
            let rel = RelativePath::parse(&entry.path)?;
            sum = sum
                .checked_add(entry.size)
                .filter(|&total| total <= MAX_TOTAL_BYTES)
                .ok_or_else(|| AppError::new(ErrorCode::TooLarge, "total bytes overflow"))?;
            parsed.push((rel, entry.size));
        }
        if sum != self.total_bytes {
            return Err(AppError::new(
                ErrorCode::ProtocolError,
                "manifest total bytes mismatch",
            ));
        }
        Ok(parsed)
    }
}

/// 接收端发往发送端的控制消息。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Hello { version: u8, secret: String },
    StartTransfer,
    Reject,
    Cancel,
    AckComplete,
}

/// 发送端发往接收端的控制与文件界定消息。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Manifest(TransferManifest),
    AuthRejected,
    FileStart {
        index: usize,
        path: String,
        size: u64,
    },
    FileEnd {
        index: usize,
        blake3: String,
    },
    TransferComplete,
    Cancelled,
    Error {
        reason: String,
    },
}

/// 写入单条长度前缀 JSON 帧并刷新。
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> AppResult<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)
        .map_err(|err| AppError::new(ErrorCode::ProtocolError, err.to_string()))?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(AppError::new(
            ErrorCode::TooLarge,
            "control frame exceeds maximum size",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| AppError::new(ErrorCode::TooLarge, "frame length overflow"))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;
    Ok(())
}

/// 读取并解析单条长度前缀 JSON 帧，强制限制帧大小防止恶意内存分配。
pub async fn read_frame<R, T>(reader: &mut R) -> AppResult<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        return Err(AppError::new(
            ErrorCode::ProtocolError,
            format!("invalid control frame size: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;
    serde_json::from_slice(&payload)
        .map_err(|err| AppError::new(ErrorCode::ProtocolError, err.to_string()))
}
