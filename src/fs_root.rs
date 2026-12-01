//! 句柄级安全文件系统边界：统一支撑单文件/目录发送遍历与接收端原子不覆盖落盘。
//! @author kongweiguang
//!
//! 安全模型与 `lan-transfer` 保持同一高标准：
//! - 绝不使用 `canonicalize` + 字符串前缀比较，所有子项访问均从已钉住的父目录句柄逐段打开；
//! - Windows 使用 `NtCreateFile` + `OBJ_DONT_REPARSE`；
//! - Linux 使用 `openat` + `O_NOFOLLOW` + `O_TMPFILE` / `/proc/self/fd` 绑定提交；
//! - macOS 使用 `openat` + `O_NOFOLLOW` + `renameatx_np(RENAME_EXCL)`；
//! - 任何未提交的暂存文件均由 `StagingGuard` 托管，取消、报错或校验失败立即清理。

use std::{fs::File, io, path::Path};

use crate::{
    config::{
        MAX_DIR_ENTRIES, MAX_FILE_BYTES, MAX_PATH_COMPONENTS, MAX_RENAME_ATTEMPTS, MAX_TOTAL_BYTES,
    },
    error::{AppError, AppResult, ErrorCode},
    path::{RelativePath, is_restricted_segment, validate_segment},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fs_root/unix.rs"]
mod platform;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
#[path = "fs_root/unsupported.rs"]
mod platform;
#[cfg(windows)]
#[path = "fs_root/windows.rs"]
mod platform;

/// 目录条目类型；只允许普通文件与真实目录，链接/设备/FIFO 一律不可见。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    File,
    Directory,
}

/// 句柄枚举出的单个安全目录项。
#[derive(Clone, Debug)]
pub struct DirEntryInfo {
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
}

/// 已安全打开的普通文件句柄及元数据。
pub struct OpenedFile {
    pub file: File,
    pub size: u64,
}

/// 发送清单中的单条文件元数据（只含安全相对路径与字节数，不含本机绝对路径）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalFileItem {
    pub rel_path: RelativePath,
    pub size: u64,
}

/// 发送端锁定的分享源：要么锁定单个普通文件所在父目录 + 文件名，要么锁定共享根目录句柄。
pub enum ShareSource {
    SingleFile {
        parent: DirHandle,
        file_name: String,
        size: u64,
    },
    Directory {
        root: DirHandle,
        root_name: String,
        files: Vec<LocalFileItem>,
        total_bytes: u64,
    },
}

impl ShareSource {
    /// 打开单个待发送文件：锁定父目录句柄并以 no-follow 验证目标为普通非硬链接文件。
    pub fn open_file(path: &Path) -> AppResult<Self> {
        if path.as_os_str().is_empty() {
            return Err(AppError::new(ErrorCode::PathRejected, "empty file path"));
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(AppError::rejected)?;
        validate_segment(file_name)?;
        let parent_path = path.parent().ok_or_else(AppError::rejected)?;
        if parent_path.as_os_str().is_empty() {
            return Err(AppError::rejected());
        }
        let parent = DirHandle::open_ambient(parent_path).map_err(AppError::io)?;
        let opened = parent.open_file_child(file_name)?;
        if opened.size > MAX_FILE_BYTES {
            return Err(AppError::new(
                ErrorCode::TooLarge,
                "file exceeds single file limit",
            ));
        }
        Ok(Self::SingleFile {
            parent,
            file_name: file_name.to_owned(),
            size: opened.size,
        })
    }

    /// 打开待发送目录并轻量遍历出所有安全文件清单（仅读取元数据，不提前算哈希）。
    pub fn open_directory(path: &Path) -> AppResult<Self> {
        if path.as_os_str().is_empty() {
            return Err(AppError::new(ErrorCode::PathRejected, "empty dir path"));
        }
        let root_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(AppError::rejected)?;
        if is_restricted_segment(root_name) {
            return Err(AppError::rejected());
        }
        validate_segment(root_name)?;
        let root = DirHandle::open_ambient(path).map_err(AppError::io)?;

        let mut files = Vec::new();
        let mut total_bytes = 0u64;
        collect_directory_files(&root, &[], &mut files, &mut total_bytes)?;
        if files.is_empty() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "directory contains no shareable regular files",
            ));
        }
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(Self::Directory {
            root,
            root_name: root_name.to_owned(),
            files,
            total_bytes,
        })
    }

    /// 展示名（单文件名或顶层文件夹名），绝不包含任何上级绝对路径。
    pub fn root_name(&self) -> &str {
        match self {
            Self::SingleFile { file_name, .. } => file_name,
            Self::Directory { root_name, .. } => root_name,
        }
    }

    /// 是否为文件夹分享模式。
    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }

    /// 待发送文件总数。
    pub fn total_files(&self) -> usize {
        match self {
            Self::SingleFile { .. } => 1,
            Self::Directory { files, .. } => files.len(),
        }
    }

    /// 待发送总字节数。
    pub fn total_bytes(&self) -> u64 {
        match self {
            Self::SingleFile { size, .. } => *size,
            Self::Directory { total_bytes, .. } => *total_bytes,
        }
    }

    /// 返回按稳定顺序排列的文件列表。
    pub fn file_items(&self) -> Vec<LocalFileItem> {
        match self {
            Self::SingleFile {
                file_name, size, ..
            } => {
                let rel_path = RelativePath::from_segments(vec![file_name.clone()])
                    .expect("validated file name");
                vec![LocalFileItem {
                    rel_path,
                    size: *size,
                }]
            }
            Self::Directory { files, .. } => files.clone(),
        }
    }

    /// 安全打开清单中的某个待发送文件。
    pub fn open_item(&self, rel_path: &RelativePath) -> AppResult<OpenedFile> {
        match self {
            Self::SingleFile {
                parent, file_name, ..
            } => {
                if rel_path.segments().len() != 1 || rel_path.file_name() != file_name {
                    return Err(AppError::rejected());
                }
                parent.open_file_child(file_name)
            }
            Self::Directory { root, .. } => {
                let mut current = root.try_clone()?;
                for segment in rel_path.parent_segments() {
                    current = current.open_dir_child(segment)?;
                }
                current.open_file_child(rel_path.file_name())
            }
        }
    }
}

/// 递归安全枚举目录：逐段 `no-follow` 打开，强制执行条目总数、目录深度与总大小上限。
fn collect_directory_files(
    dir: &DirHandle,
    prefix: &[String],
    out: &mut Vec<LocalFileItem>,
    total_bytes: &mut u64,
) -> AppResult<()> {
    if prefix.len() >= MAX_PATH_COMPONENTS {
        return Err(AppError::new(
            ErrorCode::TooLarge,
            "directory nesting too deep",
        ));
    }
    let mut entries = dir.entries()?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for entry in entries {
        if validate_segment(&entry.name).is_err() {
            continue;
        }
        let mut segments = prefix.to_vec();
        segments.push(entry.name.clone());
        match entry.kind {
            EntryKind::Directory => {
                if segments.len() >= MAX_PATH_COMPONENTS {
                    return Err(AppError::new(
                        ErrorCode::TooLarge,
                        "directory nesting too deep",
                    ));
                }
                let child = dir.open_dir_child(&entry.name)?;
                collect_directory_files(&child, &segments, out, total_bytes)?;
            }
            EntryKind::File => {
                if out.len() >= MAX_DIR_ENTRIES {
                    return Err(AppError::new(
                        ErrorCode::TooLarge,
                        "too many files in directory",
                    ));
                }
                // 以真实 no-follow 打开校验非硬链接并获取精确大小，避免把不可读或硬链接文件写进清单。
                let opened = match dir.open_file_child(&entry.name) {
                    Ok(opened) => opened,
                    Err(err) if err.code == ErrorCode::PermissionDenied => continue,
                    Err(err) => return Err(err),
                };
                if opened.size > MAX_FILE_BYTES {
                    return Err(AppError::new(
                        ErrorCode::TooLarge,
                        "file exceeds single file limit",
                    ));
                }
                *total_bytes = total_bytes
                    .checked_add(opened.size)
                    .filter(|&sum| sum <= MAX_TOTAL_BYTES)
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::TooLarge, "total transfer size exceeds limit")
                    })?;
                let rel_path = RelativePath::from_segments(segments)?;
                out.push(LocalFileItem {
                    rel_path,
                    size: opened.size,
                });
            }
        }
    }
    Ok(())
}

/// 接收端保存根目录：单文件直接提交到该目录；文件夹先排他创建不覆盖的顶层子目录再逐文件提交。
pub struct ReceiveRoot {
    root: DirHandle,
    /// 文件夹模式下已创建的顶层目录名（可能是自动重命名后的 `folder (1)`）。
    created_folder: Option<String>,
}

impl ReceiveRoot {
    /// 打开用户指定的接收保存根目录，拒绝链接/重解析点。
    pub fn open(path: &Path) -> AppResult<Self> {
        if path.as_os_str().is_empty() {
            return Err(AppError::new(ErrorCode::PathRejected, "empty save dir"));
        }
        let root = DirHandle::open_ambient(path).map_err(AppError::io)?;
        Ok(Self {
            root,
            created_folder: None,
        })
    }

    /// 文件夹接收时先在保存目录下排他创建顶层目录（同名自动改名 `name (1)`），返回新的接收根。
    pub fn prepare_folder(self, desired_name: &str) -> AppResult<Self> {
        validate_segment(desired_name)?;
        let (actual_name, folder_handle) = self.root.create_unique_dir_child(desired_name)?;
        Ok(Self {
            root: folder_handle,
            created_folder: Some(actual_name),
        })
    }

    /// 返回文件夹模式下实际创建的顶层目录名（若为单文件模式则为 `None`）。
    pub fn created_folder_name(&self) -> Option<&str> {
        self.created_folder.as_deref()
    }

    /// 为待接收文件安全准备父目录并创建独占暂存文件守卫。
    pub fn begin_file(&self, rel_path: &RelativePath) -> AppResult<StagingGuard> {
        let mut current = self.root.try_clone()?;
        for segment in rel_path.parent_segments() {
            current = current.ensure_dir_child(segment)?;
        }
        let (staging, file) = current.create_staging_file()?;
        Ok(StagingGuard {
            dir: current,
            file: Some(file),
            identity_handle: None,
            staging,
            committed: false,
        })
    }
}

/// 暂存文件守卫：未提交时 Drop 自动按身份绑定删除暂存文件，杜绝取消/异常残留垃圾文件。
pub struct StagingGuard {
    dir: DirHandle,
    file: Option<File>,
    /// 当写句柄移交给异步 `tokio::fs::File` 时保留的同对象克隆句柄，用于在取消/出错 Drop 时按文件身份安全清理。
    identity_handle: Option<File>,
    staging: String,
    committed: bool,
}

impl StagingGuard {
    /// 获取可写文件句柄引用，供同步测试或小块写入使用。
    pub fn file_mut(&mut self) -> AppResult<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| AppError::new(ErrorCode::Io, "staging file unavailable"))
    }

    /// 将写句柄安全移交给 `tokio::fs::File` 做无阻塞异步写入，同时保留一份身份句柄供取消时清理。
    pub fn take_async_writer(&mut self) -> AppResult<tokio::fs::File> {
        let file = self
            .file
            .take()
            .ok_or_else(|| AppError::new(ErrorCode::Io, "staging file already taken"))?;
        let identity = file.try_clone().map_err(AppError::io)?;
        self.identity_handle = Some(identity);
        Ok(tokio::fs::File::from_std(file))
    }

    /// 异步写入完成后归还写句柄并执行刷盘与「原子不覆盖」提交；此方法应在 `spawn_blocking` 中调用。
    pub fn commit_returned(mut self, file: File, desired_name: &str) -> AppResult<String> {
        validate_segment(desired_name)?;
        // 先释放辅助身份句柄，确保重命名时仅持有唯一写句柄。
        drop(self.identity_handle.take());
        file.sync_all().map_err(AppError::io)?;
        let committed_name = self.dir.commit_staging(file, &self.staging, desired_name)?;
        self.committed = true;
        Ok(committed_name)
    }

    /// 同步路径便捷提交：刷盘后以「原子不覆盖」方式提交为最终文件名，返回最终实际落盘名。
    pub fn commit(mut self, desired_name: &str) -> AppResult<String> {
        let file = self
            .file
            .take()
            .ok_or_else(|| AppError::new(ErrorCode::Io, "staging file already consumed"))?;
        self.commit_returned(file, desired_name)
    }
}

impl Drop for StagingGuard {
    /// 未提交的暂存文件在取消或出错路径上立即按文件身份清理。
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(owned) = self.file.take().or_else(|| self.identity_handle.take()) {
            let _ = self.dir.remove_staging_if_owned(&self.staging, &owned);
        }
    }
}

/// 平台目录句柄包装；所有子操作均以句柄为根。
pub struct DirHandle {
    #[cfg(windows)]
    handle: std::os::windows::io::OwnedHandle,
    #[cfg(unix)]
    file: File,
}

impl DirHandle {
    /// 从绝对路径打开根目录；只允许入口使用，运行期逐段从根句柄访问。
    pub fn open_ambient(path: &Path) -> io::Result<Self> {
        platform::open_ambient_dir(path)
    }

    /// 复制独立目录句柄，确保并发读取不共享光标。
    pub fn try_clone(&self) -> AppResult<Self> {
        platform::clone_dir(self).map_err(AppError::io)
    }

    /// 安全打开子目录，拒绝符号链接或重解析点。
    pub fn open_dir_child(&self, name: &str) -> AppResult<Self> {
        platform::open_dir_child(self, name).map_err(AppError::io)
    }

    /// 排他创建不重名的子目录（用于文件夹接收顶层目录，绝不覆盖已有目录）。
    pub fn create_unique_dir_child(&self, desired: &str) -> AppResult<(String, Self)> {
        for candidate in folder_rename_candidates(desired) {
            match platform::create_dir_child(self, &candidate) {
                Ok(handle) => return Ok((candidate, handle)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(AppError::io(err)),
            }
        }
        Err(AppError::new(
            ErrorCode::Io,
            "folder rename candidates exhausted",
        ))
    }

    /// 确保子目录存在并安全打开：先尝试排他创建，已存在时再以 no-follow 打开验证是真实目录。
    pub fn ensure_dir_child(&self, name: &str) -> AppResult<Self> {
        match platform::create_dir_child(self, name) {
            Ok(handle) => Ok(handle),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => self.open_dir_child(name),
            Err(err) => Err(AppError::io(err)),
        }
    }

    /// 枚举目录项，隐藏项与链接已由平台层过滤。
    pub fn entries(&self) -> AppResult<Vec<DirEntryInfo>> {
        platform::read_entries(self).map_err(AppError::io)
    }

    /// 打开普通只读文件，拒绝目录、链接与多硬链接文件。
    pub fn open_file_child(&self, name: &str) -> AppResult<OpenedFile> {
        platform::open_file_child(self, name).map_err(AppError::io)
    }

    /// 创建独占暂存文件。
    pub fn create_staging_file(&self) -> AppResult<(String, File)> {
        platform::create_staging(self).map_err(AppError::io)
    }

    /// 原子不覆盖提交暂存文件，必要时自动重命名为 `stem (n).ext`。
    pub fn commit_staging(&self, file: File, staging: &str, desired: &str) -> AppResult<String> {
        platform::commit_staging(self, file, staging, desired).map_err(AppError::io)
    }

    /// 仅当目录项仍指向我们持有的暂存文件对象时才删除。
    pub fn remove_staging_if_owned(&self, name: &str, owned: &File) -> AppResult<bool> {
        platform::remove_staging_if_owned(self, name, owned).map_err(AppError::io)
    }
}

/// 目录条目上限判定：超过 `limit` 立即失败，不静默截断。
pub(super) fn exceeds_entry_limit(count: usize, limit: usize) -> bool {
    count > limit
}

/// 生成文件不覆盖候选名：`name.ext` -> `name (1).ext` -> `name (2).ext`。
pub(super) fn rename_candidates(desired: &str) -> Vec<String> {
    let mut names = vec![desired.to_owned()];
    let (stem, extension) = match desired.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, Some(ext)),
        _ => (desired, None),
    };
    for index in 1..=MAX_RENAME_ATTEMPTS {
        let candidate = match extension {
            Some(ext) => format!("{stem} ({index}).{ext}"),
            None => format!("{stem} ({index})"),
        };
        if candidate.len() <= crate::config::MAX_NAME_BYTES {
            names.push(candidate);
        }
    }
    names
}

/// 生成目录不覆盖候选名：`folder` -> `folder (1)` -> `folder (2)`。
fn folder_rename_candidates(desired: &str) -> Vec<String> {
    let mut names = vec![desired.to_owned()];
    for index in 1..=MAX_RENAME_ATTEMPTS {
        let candidate = format!("{desired} ({index})");
        if candidate.len() <= crate::config::MAX_NAME_BYTES {
            names.push(candidate);
        }
    }
    names
}

/// 生成随机暂存名后缀，降低并发写入冲突概率。
pub(super) fn random_token(attempt: u32) -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    let value = u64::from_le_bytes(bytes);
    format!("{value:016x}-{attempt}")
}
