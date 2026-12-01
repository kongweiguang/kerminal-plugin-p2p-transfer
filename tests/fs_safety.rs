//! 路径安全校验与跨平台句柄级文件层回归测试。
//! @author kongweiguang

use std::io::Write as _;

use kerminal_plugin_p2p_transfer::{
    config::TEMP_PREFIX,
    error::ErrorCode,
    fs_root::{ReceiveRoot, ShareSource},
    path::RelativePath,
};

/// 常见目录穿越、隐藏项、暂存前缀与 Windows 保留名必须全部拒绝。
#[test]
fn relative_path_rejects_escapes_and_reserved_names() {
    for bad in [
        "",
        "/",
        "/etc/passwd",
        "a/../b",
        "../secret",
        "./a",
        "a\\b",
        "a:stream",
        "C:/Windows/win.ini",
        ".env",
        "sub/.git/config",
        &format!("{TEMP_PREFIX}123"),
        "CON",
        "nul.txt",
        "COM1.log",
        "trailing ",
        "trailing.",
    ] {
        assert_eq!(
            RelativePath::parse(bad).unwrap_err().code,
            ErrorCode::PathRejected,
            "should reject `{bad}`"
        );
    }

    let ok = RelativePath::parse("2026/中文目录/报告.pdf").unwrap();
    assert_eq!(ok.to_wire(), "2026/中文目录/报告.pdf");
    assert_eq!(ok.file_name(), "报告.pdf");
    assert_eq!(ok.parent_segments(), &["2026", "中文目录"]);
}

/// 分享目录遍历必须过滤隐藏文件，同时正确收录嵌套子目录与中文文件，并拒绝把隐藏目录本身作为共享根。
#[test]
fn share_source_directory_filters_hidden_and_collects_nested() {
    let dir = tempfile::tempdir().unwrap();
    // tempfile 根目录本身以 `.tmp` 开头，恰好顺便验证隐藏根目录会被拒绝。
    assert_eq!(
        ShareSource::open_directory(dir.path())
            .err()
            .expect("hidden root must fail")
            .code,
        ErrorCode::PathRejected
    );

    let root = dir.path().join("workspace");
    std::fs::create_dir_all(root.join("docs/sub")).unwrap();
    std::fs::write(root.join(".secret"), b"hidden").unwrap();
    std::fs::write(root.join("README.md"), b"hello").unwrap();
    std::fs::write(root.join("docs/sub/中文说明.txt"), b"1234567890").unwrap();

    let source = ShareSource::open_directory(&root).unwrap();
    assert!(source.is_dir());
    assert_eq!(source.root_name(), "workspace");
    assert_eq!(source.total_files(), 2);
    assert_eq!(source.total_bytes(), 15);
    let paths = source
        .file_items()
        .into_iter()
        .map(|item| item.rel_path.to_wire())
        .collect::<Vec<_>>();
    assert_eq!(paths, vec!["README.md", "docs/sub/中文说明.txt"]);
}

/// 接收端提交必须绝不覆盖已有同名文件，同名时自动改为 `name (1).ext`；未提交暂存 Drop 即清理。
#[test]
fn receive_root_never_overwrites_and_cleans_uncommitted_staging() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("report.txt"), b"existing").unwrap();

    let root = ReceiveRoot::open(dir.path()).unwrap();
    let rel = RelativePath::parse("report.txt").unwrap();

    // 1. 正常提交遇到同名，自动重命名并保留原文件不变。
    let mut guard = root.begin_file(&rel).unwrap();
    guard.file_mut().unwrap().write_all(b"incoming").unwrap();
    let committed = guard.commit("report.txt").unwrap();
    assert_eq!(committed, "report (1).txt");
    assert_eq!(
        std::fs::read(dir.path().join("report.txt")).unwrap(),
        b"existing"
    );
    assert_eq!(
        std::fs::read(dir.path().join("report (1).txt")).unwrap(),
        b"incoming"
    );

    // 2. 模拟传输中途取消（不调用 commit 直接 Drop），目录中绝不残留任何 `.kpt-tmp-*` 文件。
    {
        let mut aborted = root.begin_file(&rel).unwrap();
        aborted.file_mut().unwrap().write_all(b"partial").unwrap();
    }
    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(TEMP_PREFIX))
        .collect::<Vec<_>>();
    assert!(
        leftovers.is_empty(),
        "found leftover staging: {leftovers:?}"
    );
}

/// 接收文件夹时若同名目录已存在，必须自动创建 `folder (1)`，绝不混入或覆盖原目录内容。
#[test]
fn receive_root_folder_mode_auto_renames_existing_folder() {
    let save_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(save_dir.path().join("release")).unwrap();
    std::fs::write(save_dir.path().join("release/old.txt"), b"keep").unwrap();

    let root = ReceiveRoot::open(save_dir.path())
        .unwrap()
        .prepare_folder("release")
        .unwrap();
    assert_eq!(root.created_folder_name(), Some("release (1)"));

    let rel = RelativePath::parse("nested/new.txt").unwrap();
    let mut guard = root.begin_file(&rel).unwrap();
    guard.file_mut().unwrap().write_all(b"fresh").unwrap();
    guard.commit(rel.file_name()).unwrap();

    assert_eq!(
        std::fs::read(save_dir.path().join("release/old.txt")).unwrap(),
        b"keep"
    );
    assert_eq!(
        std::fs::read(save_dir.path().join("release (1)/nested/new.txt")).unwrap(),
        b"fresh"
    );
}
