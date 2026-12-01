//! 类型化业务错误定义，严格隔离内部实现细节与用户可见提示。
//! @author kongweiguang

use std::{fmt, io};

/// 稳定错误分类，供上层映射到对应本地化文案与 RPC 错误码。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    InvalidInput,
    PathRejected,
    NotFound,
    PermissionDenied,
    TooLarge,
    Unsupported,
    InvalidTicket,
    AuthFailed,
    ProtocolError,
    NetworkError,
    Timeout,
    IntegrityMismatch,
    Cancelled,
    Busy,
    Expired,
    Io,
}

/// 插件统一错误类型：保留机器可读分类与供日志/测试使用的内部说明。
#[derive(Clone, Debug)]
pub struct AppError {
    pub code: ErrorCode,
    pub detail: String,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    /// 显式构造类型化错误，要求调用方明确指定错误分类。
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// 路径或文件名未通过安全校验时的统一拒绝错误。
    pub fn rejected() -> Self {
        Self::new(ErrorCode::PathRejected, "path rejected")
    }

    /// 把标准库 IO 错误按错误种类归类，避免裸 OS 错误直接穿透到界面。
    pub fn io(error: io::Error) -> Self {
        let code = match error.kind() {
            io::ErrorKind::NotFound => ErrorCode::NotFound,
            io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            io::ErrorKind::FileTooLarge => ErrorCode::TooLarge,
            io::ErrorKind::Unsupported => ErrorCode::Unsupported,
            io::ErrorKind::TimedOut => ErrorCode::Timeout,
            io::ErrorKind::Interrupted => ErrorCode::Cancelled,
            _ => ErrorCode::Io,
        };
        Self::new(code, error.to_string())
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.detail)
    }
}

impl std::error::Error for AppError {}
