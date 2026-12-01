//! Windows 句柄级文件实现：全部子项打开、创建、枚举、改名与删除均经 NT API + OBJ_DONT_REPARSE。
//! @author kongweiguang

use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, HandleOrInvalid, OwnedHandle},
    },
    path::Path,
    ptr,
};

use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION, FILE_NON_DIRECTORY_FILE,
        FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
        FileDispositionInformation, FileRenameInformation, NtCreateFile, NtSetInformationFile,
    },
};
use windows_sys::Win32::{
    Foundation::{HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ID_BOTH_DIR_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_TRAVERSE, FILE_WRITE_DATA, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
        GetFileInformationByHandle, GetFileInformationByHandleEx, SYNCHRONIZE,
    },
    System::IO::IO_STATUS_BLOCK,
};

use super::{DirEntryInfo, DirHandle, EntryKind, OpenedFile};
use crate::config::TEMP_PREFIX;

const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY
    | FILE_READ_ATTRIBUTES
    | FILE_TRAVERSE
    | FILE_ADD_FILE
    | FILE_ADD_SUBDIRECTORY
    | SYNCHRONIZE;

const DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;

/// 从绝对路径打开根目录并拒绝任何重解析点，不做 `canonicalize` 以保留链接检测语义。
pub fn open_ambient_dir(path: &Path) -> io::Result<DirHandle> {
    let absolute = std::path::absolute(path)?;
    let wide = nt_path(&absolute)?.encode_wide().collect::<Vec<u16>>();
    let mut name = unicode_string(&wide);
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: ptr::null_mut(),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let handle = nt_open(
        0,
        &attributes,
        DIR_ACCESS,
        FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )?;
    let file = File::from(handle);
    let info = handle_info(&file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "root is a reparse point",
        ));
    }
    Ok(DirHandle {
        handle: file.into(),
    })
}

/// 相对父句柄打开子目录，内核直接拒绝重解析点。
pub fn open_dir_child(parent: &DirHandle, name: &str) -> io::Result<DirHandle> {
    let wide = OsStr::new(name).encode_wide().collect::<Vec<u16>>();
    let mut unicode = unicode_string(&wide);
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.handle.as_raw_handle() as HANDLE,
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let handle = nt_open(
        0,
        &attributes,
        DIR_ACCESS,
        FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )?;
    let file = File::from(handle);
    let info = handle_info(&file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "child directory is a reparse point",
        ));
    }
    Ok(DirHandle {
        handle: file.into(),
    })
}

/// 相对父句柄排他创建子目录；同名冲突返回 `AlreadyExists`。
pub fn create_dir_child(parent: &DirHandle, name: &str) -> io::Result<DirHandle> {
    let wide = OsStr::new(name).encode_wide().collect::<Vec<u16>>();
    let mut unicode = unicode_string(&wide);
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.handle.as_raw_handle() as HANDLE,
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let handle = nt_open(
        0,
        &attributes,
        DIR_ACCESS,
        FILE_CREATE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )?;
    Ok(DirHandle { handle })
}

/// 重开同一目录对象以获得独立枚举光标，不经路径重新解析。
pub fn clone_dir(dir: &DirHandle) -> io::Result<DirHandle> {
    let mut name = windows_sys::Win32::Foundation::UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: ptr::null_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.handle.as_raw_handle() as HANDLE,
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let handle = nt_open(
        0,
        &attributes,
        DIR_ACCESS,
        FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )?;
    Ok(DirHandle { handle })
}

/// 使用句柄相对 `FileIdBothDirectoryInfo` 枚举目录项，严格校验边界并过滤隐藏/重解析项。
pub fn read_entries(dir: &DirHandle) -> io::Result<Vec<DirEntryInfo>> {
    let mut buffer = vec![0u64; DIRECTORY_BUFFER_BYTES / 8];
    let mut entries = Vec::new();
    let mut class: FILE_INFO_BY_HANDLE_CLASS = FileIdBothDirectoryRestartInfo;
    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.handle.as_raw_handle() as HANDLE,
                class,
                buffer.as_mut_ptr() as *mut _,
                DIRECTORY_BUFFER_BYTES as u32,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(18) {
                break;
            }
            return Err(error);
        }
        class = FileIdBothDirectoryInfo;
        parse_batch(&buffer, DIRECTORY_BUFFER_BYTES, &mut entries)?;
        if super::exceeds_entry_limit(entries.len(), crate::config::MAX_DIR_ENTRIES) {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "directory has too many entries",
            ));
        }
    }
    Ok(entries)
}

/// 解析内核返回的一批 `FILE_ID_BOTH_DIR_INFO` 记录，拒绝任何偏移越界或奇数名字长度。
fn parse_batch(
    buffer: &[u64],
    buffer_bytes: usize,
    entries: &mut Vec<DirEntryInfo>,
) -> io::Result<()> {
    let buffer_bytes = buffer_bytes.min(std::mem::size_of_val(buffer));
    let base = buffer.as_ptr() as *const u8;
    let header = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
    let mut offset = 0usize;
    let mut name = Vec::new();
    let mut info = FILE_ID_BOTH_DIR_INFO::default();
    loop {
        if offset + header > buffer_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory header out of range",
            ));
        }
        unsafe {
            ptr::copy_nonoverlapping(
                base.add(offset),
                &mut info as *mut FILE_ID_BOTH_DIR_INFO as *mut u8,
                header,
            );
        }
        let name_bytes = info.FileNameLength as usize;
        if !name_bytes.is_multiple_of(2) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "odd file name length",
            ));
        }
        let name_end = offset + header + name_bytes;
        if name_end > buffer_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory entry name out of range",
            ));
        }
        name.clear();
        name.extend((0..name_bytes / 2).map(|index| unsafe {
            ptr::read_unaligned(base.add(offset + header + index * 2) as *const u16)
        }));
        if let Ok(name) = String::from_utf16(&name)
            && let Some(entry) = classify(&name, info.FileAttributes, info.EndOfFile)
        {
            entries.push(entry);
        }
        if info.NextEntryOffset == 0 {
            return Ok(());
        }
        let next = info.NextEntryOffset as usize;
        if next < header + name_bytes || offset + next > buffer_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "next entry offset out of range",
            ));
        }
        offset += next;
    }
}

/// 过滤 `.`、`..`、隐藏属性、重解析点与内部暂存前缀。
fn classify(name: &str, attributes: u32, size: i64) -> Option<DirEntryInfo> {
    if name.is_empty() || name == "." || name == ".." || crate::path::is_restricted_segment(name) {
        return None;
    }
    if attributes & FILE_ATTRIBUTE_HIDDEN != 0 || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return None;
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Some(DirEntryInfo {
            name: name.to_owned(),
            kind: EntryKind::Directory,
            size: None,
        });
    }
    Some(DirEntryInfo {
        name: name.to_owned(),
        kind: EntryKind::File,
        size: u64::try_from(size).ok(),
    })
}

/// 打开只读普通文件：拒绝目录、重解析点与多硬链接文件。
pub fn open_file_child(parent: &DirHandle, name: &str) -> io::Result<OpenedFile> {
    let handle = open_child(
        parent,
        name,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_NON_DIRECTORY_FILE,
    )?;
    let file = File::from(handle);
    let info = handle_info(&file)?;
    if info.nNumberOfLinks != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hard linked file",
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reparse point",
        ));
    }
    Ok(OpenedFile {
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        file,
    })
}

/// 创建唯一独占暂存文件。
pub fn create_staging(dir: &DirHandle) -> io::Result<(String, File)> {
    for attempt in 0..32u32 {
        let name = format!("{TEMP_PREFIX}{}", super::random_token(attempt));
        let wide = OsStr::new(&name).encode_wide().collect::<Vec<u16>>();
        let mut unicode = unicode_string(&wide);
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: dir.handle.as_raw_handle() as HANDLE,
            ObjectName: &mut unicode,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            SecurityDescriptor: ptr::null(),
            SecurityQualityOfService: ptr::null(),
        };
        match nt_open(
            0,
            &attributes,
            FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        ) {
            Ok(handle) => return Ok((name, File::from(handle))),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "staging name exhausted",
    ))
}

/// 基于暂存写句柄直接执行不覆盖改名提交，杜绝并发替换同名暂存的窗口。
pub fn commit_staging(
    dir: &DirHandle,
    staging_file: File,
    _staging: &str,
    desired: &str,
) -> io::Result<String> {
    for candidate in super::rename_candidates(desired) {
        match rename_handle(dir, staging_file.as_raw_handle(), &candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "rename candidates exhausted",
    ))
}

/// 对源句柄执行 `FileRenameInformation`（`ReplaceIfExists = false`）并按父目录句柄相对定位目标名。
fn rename_handle(
    dir: &DirHandle,
    source: std::os::windows::io::RawHandle,
    to: &str,
) -> io::Result<()> {
    let wide = OsStr::new(to).encode_wide().collect::<Vec<u16>>();
    let name_offset = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let total = (name_offset + wide.len() * 2).max(std::mem::size_of::<FILE_RENAME_INFORMATION>());
    let mut buffer = vec![0u64; total.div_ceil(8)];
    let base = buffer.as_mut_ptr() as *mut u8;
    unsafe {
        ptr::write(
            base as *mut FILE_RENAME_INFORMATION,
            FILE_RENAME_INFORMATION {
                Anonymous: windows_sys::Wdk::Storage::FileSystem::FILE_RENAME_INFORMATION_0 {
                    Flags: 0,
                },
                RootDirectory: dir.handle.as_raw_handle() as HANDLE,
                FileNameLength: (wide.len() * 2) as u32,
                FileName: [0],
            },
        );
        ptr::copy_nonoverlapping(wide.as_ptr(), base.add(name_offset) as *mut u16, wide.len());
    }
    let mut status = IO_STATUS_BLOCK::default();
    let nt = unsafe {
        NtSetInformationFile(
            source as HANDLE,
            &mut status,
            base as *const _,
            total as u32,
            FileRenameInformation,
        )
    };
    if nt < 0 {
        return Err(nt_error(nt));
    }
    Ok(())
}

/// 仅当目录项仍指向本进程持有的暂存文件对象时才设置删除标记。
pub fn remove_staging_if_owned(dir: &DirHandle, name: &str, owned: &File) -> io::Result<bool> {
    let ours = handle_info(owned)?;
    let handle = match open_child(dir, name, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0) {
        Ok(handle) => handle,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let file = File::from(handle);
    let candidate = handle_info(&file)?;
    if candidate.dwVolumeSerialNumber != ours.dwVolumeSerialNumber
        || candidate.nFileIndexHigh != ours.nFileIndexHigh
        || candidate.nFileIndexLow != ours.nFileIndexLow
    {
        return Ok(false);
    }
    let info = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
    let mut status = IO_STATUS_BLOCK::default();
    let nt = unsafe {
        NtSetInformationFile(
            file.as_raw_handle() as HANDLE,
            &mut status,
            &info as *const _ as *const _,
            std::mem::size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
            FileDispositionInformation,
        )
    };
    if nt < 0 {
        return Err(nt_error(nt));
    }
    Ok(true)
}

fn open_child(dir: &DirHandle, name: &str, access: u32, kind: u32) -> io::Result<OwnedHandle> {
    let wide = OsStr::new(name).encode_wide().collect::<Vec<u16>>();
    let mut unicode = unicode_string(&wide);
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.handle.as_raw_handle() as HANDLE,
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    nt_open(
        0,
        &attributes,
        access,
        FILE_OPEN,
        kind | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )
}

fn nt_open(
    allocation: u64,
    attributes: &OBJECT_ATTRIBUTES,
    access: u32,
    disposition: u32,
    options: u32,
) -> io::Result<OwnedHandle> {
    let mut handle: HANDLE = ptr::null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    let allocation = allocation as i64;
    let nt = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            attributes,
            &mut status,
            &allocation as *const i64,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options,
            ptr::null(),
            0,
        )
    };
    if nt < 0 {
        return Err(nt_error(nt));
    }
    let handle = unsafe { HandleOrInvalid::from_raw_handle(handle as _) };
    handle
        .try_into()
        .map_err(|_| io::Error::other("invalid handle"))
}

fn nt_error(status: i32) -> io::Error {
    let code = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(code as i32)
}

fn nt_path(path: &Path) -> io::Result<std::ffi::OsString> {
    let text = path.as_os_str().to_string_lossy();
    const DOS_PREFIX: &str = "\\\\?\\";
    const NT_PREFIX: &str = "\\??\\";
    let rest = text.strip_prefix(DOS_PREFIX).unwrap_or(&text);
    if rest.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    if let Some(unc) = rest.strip_prefix("\\\\") {
        return Ok(std::ffi::OsString::from(format!("{NT_PREFIX}UNC\\{unc}")));
    }
    Ok(std::ffi::OsString::from(format!("{NT_PREFIX}{rest}")))
}

fn unicode_string(wide: &[u16]) -> windows_sys::Win32::Foundation::UNICODE_STRING {
    windows_sys::Win32::Foundation::UNICODE_STRING {
        Length: (wide.len() * 2) as u16,
        MaximumLength: (wide.len() * 2) as u16,
        Buffer: wide.as_ptr() as *mut _,
    }
}

fn handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}
