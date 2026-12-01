//! 发送/接收双状态机与声明式 Native UI 快照投影。
//! @author kongweiguang
//!
//! 所有状态统一由 Sidecar 单一源头维护，视图关闭后重开直接回放当前快照，
//! 避免前端缓存与真实运行态漂移。

use std::sync::Mutex;

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    error::AppResult,
    l10n::{Locale, format_bytes, format_speed, format_summary},
    transport::{ConnectionPathInfo, PathKind, PluginSettings, RelayPolicy},
};

/// 发送目标类型：单文件或整个文件夹。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SendKind {
    #[default]
    File,
    Directory,
}

impl SendKind {
    /// 从面板绑定字符串解析目标类型。
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "directory" => Self::Directory,
            _ => Self::File,
        }
    }

    /// 序列化回面板 `Select` 绑定值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }
}

/// 发送端显式状态机阶段。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SendPhase {
    #[default]
    Idle,
    Starting,
    Waiting,
    Transferring,
    Completed,
    Stopping,
    Failed,
}

/// 接收端显式状态机阶段。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReceivePhase {
    #[default]
    Idle,
    Connecting,
    PreviewReady,
    Receiving,
    Completed,
    Cancelling,
    Failed,
}

/// 发送侧完整运行态快照。
#[derive(Clone, Debug, Default)]
pub struct SendSnapshot {
    pub phase: SendPhase,
    pub kind: SendKind,
    pub file_path: String,
    pub dir_path: String,
    pub target_name: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub files_done: usize,
    pub bytes_done: u64,
    pub speed_bps: u64,
    pub current_file: String,
    pub ticket: String,
    pub path_info: ConnectionPathInfo,
    pub copied: bool,
    pub completed_count: u64,
}

/// 接收侧完整运行态快照。
#[derive(Clone, Debug, Default)]
pub struct ReceiveSnapshot {
    pub phase: ReceivePhase,
    pub ticket_input: String,
    pub save_dir: String,
    pub preview_name: String,
    pub preview_is_dir: bool,
    pub total_files: usize,
    pub total_bytes: u64,
    pub files_done: usize,
    pub bytes_done: u64,
    pub speed_bps: u64,
    pub current_file: String,
    pub saved_name: String,
    pub path_info: ConnectionPathInfo,
}

/// 面板统一快照。
#[derive(Clone, Debug)]
pub struct PanelSnapshot {
    pub locale: Locale,
    pub relay_policy: RelayPolicy,
    pub send: SendSnapshot,
    pub recv: ReceiveSnapshot,
    pub error: Option<String>,
}

/// 线程安全的状态容器。
pub struct State {
    inner: Mutex<PanelSnapshot>,
}

impl State {
    /// 初始化空闲状态并尝试预填默认下载目录，减少用户首次操作成本。
    pub fn new(locale: Locale) -> Self {
        let mut recv = ReceiveSnapshot::default();
        if let Some(dir) = default_downloads_dir() {
            recv.save_dir = dir;
        }
        Self {
            inner: Mutex::new(PanelSnapshot {
                locale,
                relay_policy: RelayPolicy::Default,
                send: SendSnapshot::default(),
                recv,
                error: None,
            }),
        }
    }

    /// 获取当前完整快照副本。
    pub fn snapshot(&self) -> AppResult<PanelSnapshot> {
        self.inner.lock().map(|guard| guard.clone()).map_err(|_| {
            crate::error::AppError::new(crate::error::ErrorCode::Io, "state lock poisoned")
        })
    }

    /// 原子修改状态并在回调内完成状态转换。
    pub fn update<R>(&self, f: impl FnOnce(&mut PanelSnapshot) -> R) -> AppResult<R> {
        let mut guard = self.inner.lock().map_err(|_| {
            crate::error::AppError::new(crate::error::ErrorCode::Io, "state lock poisoned")
        })?;
        Ok(f(&mut guard))
    }

    /// 同步从宿主读取到的插件设置（更新中继提示和默认保存目录）。
    pub fn apply_settings(&self, settings: &PluginSettings) -> AppResult<()> {
        self.update(|snap| {
            snap.relay_policy = settings.relay_policy.clone();
            if snap.recv.save_dir.is_empty()
                && let Some(dir) = &settings.default_save_dir
            {
                snap.recv.save_dir = dir.clone();
            }
        })
    }
}

/// 将运行态快照投影为 `resources/views/panel.json` 所需的声明式绑定对象。
pub fn project_view_data(snap: &PanelSnapshot) -> Value {
    let locale = snap.locale;

    let send_idle = matches!(snap.send.phase, SendPhase::Idle | SendPhase::Failed);
    let send_starting = snap.send.phase == SendPhase::Starting;
    let send_stopping = snap.send.phase == SendPhase::Stopping;
    let send_waiting = snap.send.phase == SendPhase::Waiting;
    let send_transferring = snap.send.phase == SendPhase::Transferring;
    let send_completed = snap.send.phase == SendPhase::Completed;
    let send_active = matches!(
        snap.send.phase,
        SendPhase::Waiting | SendPhase::Transferring | SendPhase::Completed | SendPhase::Stopping
    );
    let send_is_file = snap.send.kind == SendKind::File;
    let send_is_dir = snap.send.kind == SendKind::Directory;
    let send_active_path = if send_is_file {
        snap.send.file_path.as_str()
    } else {
        snap.send.dir_path.as_str()
    };

    let recv_idle = matches!(snap.recv.phase, ReceivePhase::Idle | ReceivePhase::Failed);
    let recv_connecting = snap.recv.phase == ReceivePhase::Connecting;
    let recv_preview = snap.recv.phase == ReceivePhase::PreviewReady;
    let recv_receiving = snap.recv.phase == ReceivePhase::Receiving;
    let recv_cancelling = snap.recv.phase == ReceivePhase::Cancelling;
    let recv_completed = snap.recv.phase == ReceivePhase::Completed;

    let (top_badge, top_is_direct, top_is_relay, top_is_idle) = compute_top_badge(snap);
    let (send_path_badge, send_path_direct, send_path_relay, send_path_waiting) =
        format_path_badge(locale, snap.send.path_info, send_waiting);
    let (recv_path_badge, recv_path_direct, recv_path_relay, recv_path_connecting) =
        format_path_badge(locale, snap.recv.path_info, false);

    let send_progress =
        compute_progress(snap.send.bytes_done, snap.send.total_bytes, send_completed);
    let recv_progress =
        compute_progress(snap.recv.bytes_done, snap.recv.total_bytes, recv_completed);

    let send_summary = if snap.send.total_files > 0 {
        format_summary(locale, snap.send.total_files, snap.send.total_bytes)
    } else {
        String::new()
    };
    let send_progress_text = format_progress_caption(
        locale,
        snap.send.bytes_done,
        snap.send.total_bytes,
        snap.send.speed_bps,
        snap.send.files_done,
        snap.send.total_files,
        &snap.send.current_file,
    );
    let send_done_notice = if send_completed {
        match locale {
            Locale::ZhCn => format!(
                "发送完成：{}（已通过 BLAKE3 校验）",
                format_summary(locale, snap.send.total_files, snap.send.total_bytes)
            ),
            Locale::En => format!(
                "Transfer complete: {} (BLAKE3 verified)",
                format_summary(locale, snap.send.total_files, snap.send.total_bytes)
            ),
        }
    } else {
        String::new()
    };

    let recv_summary = if snap.recv.total_files > 0 {
        format_summary(locale, snap.recv.total_files, snap.recv.total_bytes)
    } else {
        String::new()
    };
    let recv_progress_text = format_progress_caption(
        locale,
        snap.recv.bytes_done,
        snap.recv.total_bytes,
        snap.recv.speed_bps,
        snap.recv.files_done,
        snap.recv.total_files,
        &snap.recv.current_file,
    );
    let recv_done_notice = if recv_completed {
        match locale {
            Locale::ZhCn => format!(
                "接收完成：已保存为 {}（{}，BLAKE3 校验通过）",
                snap.recv.saved_name,
                format_summary(locale, snap.recv.total_files, snap.recv.total_bytes)
            ),
            Locale::En => format!(
                "Received as {} ({}, BLAKE3 verified)",
                snap.recv.saved_name,
                format_summary(locale, snap.recv.total_files, snap.recv.total_bytes)
            ),
        }
    } else {
        String::new()
    };

    let relay_hint = format_relay_hint(locale, &snap.relay_policy);
    let copy_ticket_label = if snap.send.copied {
        locale.pick("已复制取件码", "Ticket copied").to_owned()
    } else {
        locale.pick("复制取件码", "Copy ticket").to_owned()
    };

    #[derive(Serialize)]
    struct ViewData<'a> {
        top_badge: String,
        top_is_direct: bool,
        top_is_relay: bool,
        top_is_idle: bool,
        relay_hint: String,
        error: &'a Option<String>,
        show_error: bool,

        send_kind: &'static str,
        send_is_file: bool,
        send_is_dir: bool,
        send_file_path: &'a str,
        send_dir_path: &'a str,
        send_active_path: &'a str,
        send_editable: bool,
        send_starting: bool,
        send_stopping: bool,
        send_active: bool,
        send_show_ticket: bool,
        send_show_progress: bool,
        send_completed: bool,
        send_target_name: &'a str,
        send_summary: String,
        send_ticket: &'a str,
        send_copy_label: String,
        send_path_badge: String,
        send_path_direct: bool,
        send_path_relay: bool,
        send_path_waiting: bool,
        send_progress: f64,
        send_progress_text: String,
        send_done_notice: String,

        recv_ticket: &'a str,
        recv_save_dir: &'a str,
        recv_editable: bool,
        recv_connecting: bool,
        recv_preview: bool,
        recv_receiving: bool,
        recv_cancelling: bool,
        recv_completed: bool,
        recv_preview_name: &'a str,
        recv_summary: String,
        recv_path_badge: String,
        recv_path_direct: bool,
        recv_path_relay: bool,
        recv_path_connecting: bool,
        recv_progress: f64,
        recv_progress_text: String,
        recv_done_notice: String,
    }

    let data = ViewData {
        top_badge,
        top_is_direct,
        top_is_relay,
        top_is_idle,
        relay_hint,
        error: &snap.error,
        show_error: snap.error.is_some(),

        send_kind: snap.send.kind.as_str(),
        send_is_file,
        send_is_dir,
        send_file_path: &snap.send.file_path,
        send_dir_path: &snap.send.dir_path,
        send_active_path,
        send_editable: send_idle,
        send_starting,
        send_stopping,
        send_active,
        send_show_ticket: send_waiting || send_transferring,
        send_show_progress: send_transferring,
        send_completed,
        send_target_name: &snap.send.target_name,
        send_summary,
        send_ticket: &snap.send.ticket,
        send_copy_label: copy_ticket_label,
        send_path_badge,
        send_path_direct,
        send_path_relay,
        send_path_waiting,
        send_progress,
        send_progress_text,
        send_done_notice,

        recv_ticket: &snap.recv.ticket_input,
        recv_save_dir: &snap.recv.save_dir,
        recv_editable: recv_idle,
        recv_connecting,
        recv_preview,
        recv_receiving,
        recv_cancelling,
        recv_completed,
        recv_preview_name: &snap.recv.preview_name,
        recv_summary,
        recv_path_badge,
        recv_path_direct,
        recv_path_relay,
        recv_path_connecting,
        recv_progress,
        recv_progress_text,
        recv_done_notice,
    };

    serde_json::to_value(data).unwrap_or_else(|_| json!({}))
}

/// 生成节流增量补丁，只推送进度与路径状态相关字段，避免覆盖用户正在输入的草稿。
pub fn project_progress_patch(snap: &PanelSnapshot) -> Value {
    let full = project_view_data(snap);
    let Some(obj) = full.as_object() else {
        return json!({});
    };
    let mut patch = serde_json::Map::new();
    for key in [
        "top_badge",
        "top_is_direct",
        "top_is_relay",
        "top_is_idle",
        "send_editable",
        "send_starting",
        "send_stopping",
        "send_active",
        "send_show_ticket",
        "send_show_progress",
        "send_completed",
        "send_path_badge",
        "send_path_direct",
        "send_path_relay",
        "send_path_waiting",
        "send_progress",
        "send_progress_text",
        "send_done_notice",
        "recv_editable",
        "recv_connecting",
        "recv_preview",
        "recv_receiving",
        "recv_cancelling",
        "recv_completed",
        "recv_path_badge",
        "recv_path_direct",
        "recv_path_relay",
        "recv_path_connecting",
        "recv_progress",
        "recv_progress_text",
        "recv_done_notice",
        "error",
        "show_error",
    ] {
        if let Some(val) = obj.get(key) {
            patch.insert(key.to_owned(), val.clone());
        }
    }
    Value::Object(patch)
}

fn compute_top_badge(snap: &PanelSnapshot) -> (String, bool, bool, bool) {
    let locale = snap.locale;
    let active_info = if matches!(
        snap.recv.phase,
        ReceivePhase::Receiving | ReceivePhase::PreviewReady
    ) {
        Some(snap.recv.path_info)
    } else if matches!(snap.send.phase, SendPhase::Transferring) {
        Some(snap.send.path_info)
    } else {
        None
    };

    if let Some(info) = active_info {
        let (text, direct, relay, _) = format_path_badge(locale, info, false);
        return (text, direct, relay, !direct && !relay);
    }
    if snap.send.phase == SendPhase::Waiting {
        return (
            locale.pick("等待连接", "Waiting").to_owned(),
            false,
            true,
            false,
        );
    }
    (locale.pick("空闲", "Idle").to_owned(), false, false, true)
}

fn format_path_badge(
    locale: Locale,
    info: ConnectionPathInfo,
    waiting: bool,
) -> (String, bool, bool, bool) {
    if waiting {
        return (
            locale.pick("等待对方连接", "Waiting for peer").to_owned(),
            false,
            false,
            true,
        );
    }
    let rtt_suffix = info
        .rtt_ms
        .map(|ms| format!(" · {ms}ms"))
        .unwrap_or_default();
    match info.kind {
        PathKind::Direct => (
            format!("{}{rtt_suffix}", locale.pick("P2P 直连", "P2P Direct")),
            true,
            false,
            false,
        ),
        PathKind::Relay => (
            format!("{}{rtt_suffix}", locale.pick("中继加密", "Encrypted Relay")),
            false,
            true,
            false,
        ),
        PathKind::Connecting => (
            locale.pick("正在协商路径", "Negotiating path").to_owned(),
            false,
            false,
            true,
        ),
    }
}

fn format_relay_hint(locale: Locale, policy: &RelayPolicy) -> String {
    match policy {
        RelayPolicy::Default => locale
            .pick(
                "中继策略：公共中继（自动打洞直连，受限时加密中继）· 可在插件设置中更换自建中继",
                "Relay: Public default (auto P2P hole punching, encrypted relay fallback) · Configurable in Plugin Settings",
            )
            .to_owned(),
        RelayPolicy::Custom(urls) => match locale {
            Locale::ZhCn => format!(
                "中继策略：自定义中继（{} 个节点，优先直连）",
                urls.len()
            ),
            Locale::En => format!(
                "Relay: Custom ({} server(s), direct preferred)",
                urls.len()
            ),
        },
        RelayPolicy::Disabled => locale
            .pick(
                "中继策略：已禁用公网中继（仅局域网或直连地址可达）",
                "Relay: Disabled (direct LAN/IP connections only)",
            )
            .to_owned(),
    }
}

fn compute_progress(done: u64, total: u64, completed: bool) -> f64 {
    if completed {
        return 100.0;
    }
    if total == 0 {
        return 0.0;
    }
    ((done as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
}

fn format_progress_caption(
    locale: Locale,
    bytes_done: u64,
    total_bytes: u64,
    speed_bps: u64,
    files_done: usize,
    total_files: usize,
    current_file: &str,
) -> String {
    let base = format!(
        "{} / {} · {}",
        format_bytes(bytes_done),
        format_bytes(total_bytes),
        format_speed(speed_bps)
    );
    let files_part = if total_files > 1 {
        match locale {
            Locale::ZhCn => format!(" · {files_done}/{total_files} 个文件"),
            Locale::En => format!(" · {files_done}/{total_files} files"),
        }
    } else {
        String::new()
    };
    if current_file.is_empty() {
        format!("{base}{files_part}")
    } else {
        format!("{base}{files_part} · {current_file}")
    }
}

/// 推断本机默认下载目录，存在时自动预填接收路径。
fn default_downloads_dir() -> Option<String> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    let downloads = std::path::PathBuf::from(home).join("Downloads");
    if downloads.is_dir() {
        downloads.to_str().map(ToOwned::to_owned)
    } else {
        None
    }
}
