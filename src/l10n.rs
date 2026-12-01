//! 中英文双语运行时文案与字节/速率格式化。
//! @author kongweiguang

use crate::error::ErrorCode;

/// 运行期语言选择：根据系统区域默认识别中英文。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Locale {
    ZhCn,
    En,
}

impl Locale {
    /// 读取系统区域设置；未知或非中文环境统一回落英文。
    pub fn detect() -> Self {
        let tag = sys_locale::get_locale().unwrap_or_default();
        if tag.to_ascii_lowercase().starts_with("zh") {
            Self::ZhCn
        } else {
            Self::En
        }
    }

    /// 按语言选择二选一文案，保持调用点简洁。
    pub fn pick<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::ZhCn => zh,
            Self::En => en,
        }
    }

    /// 把类型化错误映射为可读、不泄露内部路径的提示文案。
    pub fn error_message(self, code: ErrorCode) -> String {
        let text = match code {
            ErrorCode::InvalidInput => self.pick(
                "输入参数无效，请检查后重试。",
                "Invalid input. Please check and try again.",
            ),
            ErrorCode::PathRejected => self.pick(
                "所选路径不安全或不受支持（不支持符号链接、隐藏项或保留文件名）。",
                "Path rejected (symlinks, hidden items, or reserved names are not allowed).",
            ),
            ErrorCode::NotFound => self.pick("目标文件或目录不存在。", "File or folder not found."),
            ErrorCode::PermissionDenied => self.pick(
                "没有访问该文件或目录的权限，或包含不受支持的链接文件。",
                "Permission denied, or target contains unsupported linked files.",
            ),
            ErrorCode::TooLarge => self.pick(
                "分享内容超出单次传输上限（最多 20,000 个文件 / 64 GiB）。",
                "Transfer exceeds limits (max 20,000 files / 64 GiB).",
            ),
            ErrorCode::Unsupported => self.pick(
                "当前平台或配置不受支持。",
                "Operation is unsupported on this platform or configuration.",
            ),
            ErrorCode::InvalidTicket => self.pick(
                "取件码格式无效或已损坏，请确认已完整复制以 kpt1- 开头的取件码。",
                "Invalid or corrupted ticket. Paste the full kpt1-... code.",
            ),
            ErrorCode::AuthFailed => self.pick(
                "会话口令校验失败，请确认取件码准确无误。",
                "Session authentication failed. Verify the transfer ticket.",
            ),
            ErrorCode::ProtocolError => self.pick(
                "对端协议版本不兼容或传输流异常中断。",
                "Incompatible peer protocol or unexpected stream error.",
            ),
            ErrorCode::NetworkError => self.pick(
                "无法连接对端或中继服务，请检查网络或插件中继设置。",
                "Unable to reach peer or relay server. Check network or relay settings.",
            ),
            ErrorCode::Timeout => self.pick(
                "连接或握手超时，请确认发送端仍在线并保持分享开启。",
                "Connection timed out. Make sure the sender is still sharing.",
            ),
            ErrorCode::IntegrityMismatch => self.pick(
                "文件完整性校验（BLAKE3）失败，已自动丢弃损坏数据。",
                "BLAKE3 integrity check failed; corrupted data was discarded.",
            ),
            ErrorCode::Cancelled => self.pick("传输已取消。", "Transfer cancelled."),
            ErrorCode::Busy => self.pick(
                "当前已有进行中的操作，请先停止或等待完成。",
                "Another operation is already active.",
            ),
            ErrorCode::Expired => self.pick(
                "分享已过期并自动停止。",
                "Share expired and stopped automatically.",
            ),
            ErrorCode::Io => self.pick(
                "读写本地文件失败，请检查磁盘空间与目录权限。",
                "Local file I/O failed. Check disk space and permissions.",
            ),
        };
        text.to_owned()
    }
}

/// 人性化格式化字节数（B / KiB / MiB / GiB）。
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// 格式化传输速率（例如 `12.4 MiB/s`）。
pub fn format_speed(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

/// 格式化文件总数与总大小摘要。
pub fn format_summary(locale: Locale, total_files: usize, total_bytes: u64) -> String {
    let size = format_bytes(total_bytes);
    match locale {
        Locale::ZhCn => format!("{total_files} 个文件 · {size}"),
        Locale::En => {
            if total_files == 1 {
                format!("1 file · {size}")
            } else {
                format!("{total_files} files · {size}")
            }
        }
    }
}
