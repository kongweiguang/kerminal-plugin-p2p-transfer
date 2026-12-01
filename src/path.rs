//! 安全相对路径校验：把对端或遍历得到的相对路径收敛为受限段列表，杜绝目录穿越与平台别名。
//! @author kongweiguang

use crate::{
    config::{MAX_NAME_BYTES, MAX_PATH_COMPONENTS, TEMP_PREFIX},
    error::{AppError, AppResult},
};

/// 经完整安全校验的相对路径（不含盘符、前缀斜杠、`..` 或平台保留名）。
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RelativePath {
    segments: Vec<String>,
}

impl RelativePath {
    /// 从 `/` 分隔的相对路径字符串解析；空路径或含非法段一律拒绝。
    pub fn parse(raw: &str) -> AppResult<Self> {
        if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') {
            return Err(AppError::rejected());
        }
        let mut segments = Vec::new();
        for segment in raw.split('/') {
            validate_segment(segment)?;
            segments.push(segment.to_owned());
        }
        if segments.is_empty() || segments.len() > MAX_PATH_COMPONENTS {
            return Err(AppError::rejected());
        }
        Ok(Self { segments })
    }

    /// 从已校验段列表构造，强制复用统一深度与段名门禁。
    pub fn from_segments(segments: Vec<String>) -> AppResult<Self> {
        if segments.is_empty() || segments.len() > MAX_PATH_COMPONENTS {
            return Err(AppError::rejected());
        }
        for segment in &segments {
            validate_segment(segment)?;
        }
        Ok(Self { segments })
    }

    /// 在末尾追加单个安全段，供递归目录遍历构造子项路径。
    pub fn join(&self, segment: &str) -> AppResult<Self> {
        validate_segment(segment)?;
        if self.segments.len() >= MAX_PATH_COMPONENTS {
            return Err(AppError::rejected());
        }
        let mut segments = self.segments.clone();
        segments.push(segment.to_owned());
        Ok(Self { segments })
    }

    /// 供平台句柄逐段访问的段切片。
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// 父目录的段切片（不含末级文件名）。
    pub fn parent_segments(&self) -> &[String] {
        &self.segments[..self.segments.len().saturating_sub(1)]
    }

    /// 末级文件名。
    pub fn file_name(&self) -> &str {
        self.segments.last().map(String::as_str).unwrap_or_default()
    }

    /// 序列化为统一的 `/` 分隔线缆格式，屏蔽平台路径分隔符差异。
    pub fn to_wire(&self) -> String {
        self.segments.join("/")
    }
}

/// 单个路径段安全校验：拒绝隐藏项、暂存前缀、分隔符、控制字符、尾随空格/点及 Windows 保留设备名。
pub fn validate_segment(segment: &str) -> AppResult<()> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.len() > MAX_NAME_BYTES
        || segment
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':' | '\0'))
        || segment.ends_with([' ', '.'])
        || is_reserved_name(segment)
        || is_restricted_segment(segment)
    {
        return Err(AppError::rejected());
    }
    Ok(())
}

/// 隐藏项（`.` 开头）与本插件暂存前缀一律不可见、不可共享、不可写入。
pub fn is_restricted_segment(segment: &str) -> bool {
    segment.starts_with('.') || segment.starts_with(TEMP_PREFIX)
}

/// Windows 保留设备名不区分大小写且允许带扩展名，必须按主干判定。
fn is_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or_default().to_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|number| {
            matches!(
                number,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}
