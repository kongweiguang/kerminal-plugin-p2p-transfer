//! 其他非 Linux/macOS Unix 的保守兜底：无法证明句柄级不覆盖语义时显式拒绝。
//! @author kongweiguang

use std::{fs::File, io, path::Path};

use super::{DirEntryInfo, DirHandle, OpenedFile};

pub fn open_ambient_dir(_path: &Path) -> io::Result<DirHandle> {
    Err(unsupported())
}

pub fn clone_dir(_dir: &DirHandle) -> io::Result<DirHandle> {
    Err(unsupported())
}

pub fn open_dir_child(_parent: &DirHandle, _name: &str) -> io::Result<DirHandle> {
    Err(unsupported())
}

pub fn create_dir_child(_parent: &DirHandle, _name: &str) -> io::Result<DirHandle> {
    Err(unsupported())
}

pub fn read_entries(_dir: &DirHandle) -> io::Result<Vec<DirEntryInfo>> {
    Err(unsupported())
}

pub fn open_file_child(_parent: &DirHandle, _name: &str) -> io::Result<OpenedFile> {
    Err(unsupported())
}

pub fn create_staging(_dir: &DirHandle) -> io::Result<(String, File)> {
    Err(unsupported())
}

pub fn commit_staging(
    _dir: &DirHandle,
    _staging_file: File,
    _staging: &str,
    _desired: &str,
) -> io::Result<String> {
    Err(unsupported())
}

pub fn remove_staging_if_owned(_dir: &DirHandle, _name: &str, _owned: &File) -> io::Result<bool> {
    Err(unsupported())
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "platform lacks verified handle-relative file operations",
    )
}
