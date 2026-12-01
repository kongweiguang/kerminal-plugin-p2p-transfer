//! Unix 句柄级文件实现：逐段 `openat` + `O_NOFOLLOW`，Linux 走 fd 绑定 `linkat`、macOS 走 `RENAME_NOREPLACE`。
//! @author kongweiguang

use std::{fs::File, io, os::fd::AsFd, path::Path};

use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, fstat, mkdirat, openat, statat, unlinkat},
    io::Errno,
};

#[cfg(target_os = "linux")]
use rustix::fs::linkat;
#[cfg(not(target_os = "linux"))]
use rustix::fs::{RenameFlags, renameat_with};

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

use super::{DirEntryInfo, DirHandle, EntryKind, OpenedFile};
use crate::config::TEMP_PREFIX;

/// 打开根目录并拒绝符号链接。
pub fn open_ambient_dir(path: &Path) -> io::Result<DirHandle> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(rustix::fs::CWD, path, flags, Mode::empty()).map_err(errno)?;
    Ok(DirHandle {
        file: File::from(fd),
    })
}

/// 打开子目录，遇到符号链接立即返回 ELOOP。
pub fn open_dir_child(parent: &DirHandle, name: &str) -> io::Result<DirHandle> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(parent.file.as_fd(), name, flags, Mode::empty()).map_err(errno)?;
    Ok(DirHandle {
        file: File::from(fd),
    })
}

/// 相对父句柄排他创建子目录，并立即以 `O_NOFOLLOW | O_DIRECTORY` 打开返回。
pub fn create_dir_child(parent: &DirHandle, name: &str) -> io::Result<DirHandle> {
    mkdirat(
        parent.file.as_fd(),
        name,
        Mode::RUSR | Mode::WUSR | Mode::XUSR,
    )
    .map_err(errno)?;
    open_dir_child(parent, name)
}

/// 复制目录句柄。
pub fn clone_dir(dir: &DirHandle) -> io::Result<DirHandle> {
    let fd = rustix::io::dup(dir.file.as_fd()).map_err(errno)?;
    Ok(DirHandle {
        file: File::from(fd),
    })
}

/// 枚举目录项并过滤隐藏项、符号链接及非普通文件。
pub fn read_entries(dir: &DirHandle) -> io::Result<Vec<DirEntryInfo>> {
    let mut reader = rustix::fs::Dir::read_from(dir.file.as_fd()).map_err(errno)?;
    let mut entries = Vec::new();
    loop {
        let Some(entry) = reader.read() else { break };
        let entry = entry.map_err(errno)?;
        let Ok(name) = std::str::from_utf8(entry.file_name().to_bytes()) else {
            continue;
        };
        if name == "." || name == ".." || crate::path::is_restricted_segment(name) {
            continue;
        }
        let Ok(metadata) = statat(dir.file.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let file_type = FileType::from_raw_mode(metadata.st_mode);
        if file_type == FileType::Symlink {
            continue;
        }
        if file_type == FileType::Directory {
            entries.push(DirEntryInfo {
                name: name.to_owned(),
                kind: EntryKind::Directory,
                size: None,
            });
        } else if file_type == FileType::RegularFile {
            entries.push(DirEntryInfo {
                name: name.to_owned(),
                kind: EntryKind::File,
                size: u64::try_from(metadata.st_size).ok(),
            });
        }
        if super::exceeds_entry_limit(entries.len(), crate::config::MAX_DIR_ENTRIES) {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "directory has too many entries",
            ));
        }
    }
    Ok(entries)
}

/// 打开只读普通文件：拒绝 FIFO/设备、符号链接与多硬链接文件。
pub fn open_file_child(parent: &DirHandle, name: &str) -> io::Result<OpenedFile> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = openat(parent.file.as_fd(), name, flags, Mode::empty()).map_err(errno)?;
    let metadata = fstat(fd.as_fd()).map_err(errno)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a regular file",
        ));
    }
    if metadata.st_nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hard linked file",
        ));
    }
    Ok(OpenedFile {
        file: File::from(fd),
        size: u64::try_from(metadata.st_size).unwrap_or(0),
    })
}

/// 创建独占暂存文件；Linux 优先使用匿名 `O_TMPFILE`。
pub fn create_staging(dir: &DirHandle) -> io::Result<(String, File)> {
    #[cfg(target_os = "linux")]
    if let Some(created) = create_anonymous(dir)? {
        return Ok(created);
    }
    for attempt in 0..32u32 {
        let name = format!("{TEMP_PREFIX}{}", super::random_token(attempt));
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(
            dir.file.as_fd(),
            name.as_str(),
            flags,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => return Ok((name, File::from(fd))),
            Err(Errno::EXIST) => continue,
            Err(error) => return Err(errno(error)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "staging name exhausted",
    ))
}

#[cfg(target_os = "linux")]
fn create_anonymous(dir: &DirHandle) -> io::Result<Option<(String, File)>> {
    let flags = OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC;
    match openat(dir.file.as_fd(), ".", flags, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => Ok(Some((String::new(), File::from(fd)))),
        Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => Ok(None),
        Err(error) => Err(errno(error)),
    }
}

/// 原子不覆盖提交暂存文件。
pub fn commit_staging(
    dir: &DirHandle,
    staging_file: File,
    staging: &str,
    desired: &str,
) -> io::Result<String> {
    for candidate in super::rename_candidates(desired) {
        match commit_one(dir, &staging_file, staging, &candidate) {
            Ok(()) => {
                #[cfg(target_os = "linux")]
                if !staging.is_empty() {
                    let _ = remove_staging_if_owned(dir, staging, &staging_file);
                }
                return Ok(candidate);
            }
            Err(Errno::EXIST) => continue,
            Err(error) => return Err(errno(error)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "rename candidates exhausted",
    ))
}

#[cfg(target_os = "linux")]
fn commit_one(
    dir: &DirHandle,
    staging_file: &File,
    _staging: &str,
    candidate: &str,
) -> Result<(), Errno> {
    let source = format!("/proc/self/fd/{}", staging_file.as_raw_fd());
    linkat(
        rustix::fs::CWD,
        source.as_str(),
        dir.file.as_fd(),
        candidate,
        AtFlags::SYMLINK_FOLLOW,
    )
}

#[cfg(not(target_os = "linux"))]
fn commit_one(
    dir: &DirHandle,
    _staging_file: &File,
    staging: &str,
    candidate: &str,
) -> Result<(), Errno> {
    renameat_with(
        dir.file.as_fd(),
        staging,
        dir.file.as_fd(),
        candidate,
        RenameFlags::NOREPLACE,
    )
}

/// 仅当目录项仍指向我们持有的 inode 时删除暂存目录项。
pub fn remove_staging_if_owned(dir: &DirHandle, name: &str, owned: &File) -> io::Result<bool> {
    if name.is_empty() {
        return Ok(false);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match openat(dir.file.as_fd(), name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(false),
        Err(error) => return Err(errno(error)),
    };
    let ours = fstat(owned.as_fd()).map_err(errno)?;
    let candidate = fstat(fd.as_fd()).map_err(errno)?;
    if candidate.st_dev != ours.st_dev || candidate.st_ino != ours.st_ino {
        return Ok(false);
    }
    drop(fd);
    unlinkat(dir.file.as_fd(), name, AtFlags::empty()).map_err(errno)?;
    Ok(true)
}

fn errno(error: Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}
