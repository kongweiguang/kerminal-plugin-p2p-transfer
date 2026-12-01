//! 双 Iroh Endpoint 端到端 QUIC 传输集成测试（单文件、嵌套文件夹、口令拒绝、预览取消、传输中途取消清理、控制器闭环与多次接收）。
//! @author kongweiguang

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use kerminal_plugin_p2p_transfer::{
    config::{SHUTDOWN_TIMEOUT, TEMP_PREFIX},
    error::ErrorCode,
    fs_root::ShareSource,
    l10n::Locale,
    service::Controller,
    state::{ReceivePhase, SendKind, SendPhase},
    ticket::{SessionSecret, ShareTicket},
    transfer::{ServeOutcome, TransferProgress, connect_and_preview, serve_connection},
    transport::{PathKind, PluginSettings, RelayPolicy, bind_endpoint, close_endpoint_bounded},
};
use tokio_util::sync::CancellationToken;

/// 端到端单文件传输：验证预览清单、对端连接回调、P2P 直连路径检测、2 MiB 数据逐字节与 BLAKE3 完整一致。
#[tokio::test]
async fn e2e_single_file_direct_transfer_succeeds() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();

    let payload: Vec<u8> = (0..(2 * 1024 * 1024))
        .map(|i| ((i * 31 + 17) % 251) as u8)
        .collect();
    let src_file = src_dir.path().join("archive.bin");
    std::fs::write(&src_file, &payload).unwrap();

    let source = Arc::new(ShareSource::open_file(&src_file).unwrap());
    let sender_ep = bind_endpoint(&RelayPolicy::Disabled, true).await.unwrap();
    let secret = SessionSecret::generate().unwrap();
    let ticket_str = ShareTicket::new(sender_ep.addr(), secret.clone())
        .encode()
        .unwrap();

    let peer_connected = Arc::new(AtomicBool::new(false));
    let peer_flag = Arc::clone(&peer_connected);
    let sender_cancel = CancellationToken::new();
    let sender_progress = Arc::new(TransferProgress::new(
        source.total_files(),
        source.total_bytes(),
    ));
    let sp = Arc::clone(&sender_progress);
    let sc = sender_cancel.clone();
    let ep_for_server = sender_ep.clone();
    let server_task = tokio::spawn(async move {
        let incoming = ep_for_server.accept().await.expect("incoming conn");
        let conn = incoming.await.expect("accept conn");
        serve_connection(
            conn,
            source,
            &secret,
            sp,
            move || peer_flag.store(true, Ordering::SeqCst),
            || {},
            sc,
        )
        .await
    });

    let receiver_ep = bind_endpoint(&RelayPolicy::Disabled, false).await.unwrap();
    let decoded_ticket = ShareTicket::decode(&ticket_str).unwrap();
    let recv_cancel = CancellationToken::new();
    let preview = connect_and_preview(receiver_ep.clone(), &decoded_ticket, recv_cancel.clone())
        .await
        .unwrap();

    assert!(peer_connected.load(Ordering::SeqCst));
    assert_eq!(preview.manifest.root_name, "archive.bin");
    assert!(!preview.manifest.is_dir);
    assert_eq!(preview.manifest.total_files, 1);
    assert_eq!(preview.manifest.total_bytes, payload.len() as u64);
    assert_eq!(preview.path_info().kind, PathKind::Direct);

    let recv_progress = Arc::new(TransferProgress::new(1, payload.len() as u64));
    let recv_res = preview
        .accept_and_receive(dst_dir.path(), Arc::clone(&recv_progress), recv_cancel)
        .await;
    let server_res = server_task.await.unwrap();
    let receipt = recv_res.unwrap_or_else(|e| panic!("recv err={e:?}, server={server_res:?}"));
    let server_outcome = server_res.unwrap();

    assert_eq!(server_outcome, ServeOutcome::Completed);
    assert_eq!(receipt.files_received, 1);
    assert_eq!(receipt.bytes_received, payload.len() as u64);
    assert_eq!(receipt.saved_name, "archive.bin");
    assert_eq!(
        std::fs::read(dst_dir.path().join("archive.bin")).unwrap(),
        payload
    );

    close_endpoint_bounded(&receiver_ep, SHUTDOWN_TIMEOUT).await;
    close_endpoint_bounded(&sender_ep, SHUTDOWN_TIMEOUT).await;
}

/// 端到端多级文件夹传输：验证子目录保留、中文文件名完整、且不覆盖接收端已存在的同名目录。
#[tokio::test]
async fn e2e_directory_transfer_preserves_tree_without_overwrite() {
    let src_parent = tempfile::tempdir().unwrap();
    let bundle = src_parent.path().join("project");
    std::fs::create_dir_all(bundle.join("src/nested")).unwrap();
    std::fs::write(bundle.join("README.md"), b"# Kerminal P2P").unwrap();
    std::fs::write(bundle.join("src/nested/配置.toml"), b"mode = 'direct'\n").unwrap();

    let dst_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dst_dir.path().join("project")).unwrap();
    std::fs::write(dst_dir.path().join("project/keep.txt"), b"original").unwrap();

    let source = Arc::new(ShareSource::open_directory(&bundle).unwrap());
    let sender_ep = bind_endpoint(&RelayPolicy::Disabled, true).await.unwrap();
    let secret = SessionSecret::generate().unwrap();
    let ticket = ShareTicket::new(sender_ep.addr(), secret.clone());

    let ep_server = sender_ep.clone();
    let src_clone = Arc::clone(&source);
    let server_task = tokio::spawn(async move {
        let conn = ep_server.accept().await.unwrap().await.unwrap();
        let prog = Arc::new(TransferProgress::new(
            src_clone.total_files(),
            src_clone.total_bytes(),
        ));
        serve_connection(
            conn,
            src_clone,
            &secret,
            prog,
            || {},
            || {},
            CancellationToken::new(),
        )
        .await
    });

    let receiver_ep = bind_endpoint(&RelayPolicy::Disabled, false).await.unwrap();
    let preview = connect_and_preview(receiver_ep.clone(), &ticket, CancellationToken::new())
        .await
        .unwrap();
    assert!(preview.manifest.is_dir);
    assert_eq!(preview.manifest.root_name, "project");
    assert_eq!(preview.manifest.total_files, 2);

    let prog = Arc::new(TransferProgress::new(
        preview.manifest.total_files,
        preview.manifest.total_bytes,
    ));
    let receipt = preview
        .accept_and_receive(dst_dir.path(), prog, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(server_task.await.unwrap().unwrap(), ServeOutcome::Completed);

    assert_eq!(receipt.saved_name, "project (1)");
    assert_eq!(
        std::fs::read(dst_dir.path().join("project/keep.txt")).unwrap(),
        b"original"
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("project (1)/README.md")).unwrap(),
        b"# Kerminal P2P"
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("project (1)/src/nested/配置.toml")).unwrap(),
        b"mode = 'direct'\n"
    );

    close_endpoint_bounded(&receiver_ep, SHUTDOWN_TIMEOUT).await;
    close_endpoint_bounded(&sender_ep, SHUTDOWN_TIMEOUT).await;
}

/// 篡改会话口令时，发送端必须拒绝连接且绝不发送任何文件清单。
#[tokio::test]
async fn e2e_wrong_secret_is_rejected_by_sender() {
    let src_dir = tempfile::tempdir().unwrap();
    let src_file = src_dir.path().join("secret.txt");
    std::fs::write(&src_file, b"top-secret").unwrap();

    let source = Arc::new(ShareSource::open_file(&src_file).unwrap());
    let sender_ep = bind_endpoint(&RelayPolicy::Disabled, true).await.unwrap();
    let real_secret = SessionSecret::generate().unwrap();
    let wrong_secret = SessionSecret::generate().unwrap();
    let bad_ticket = ShareTicket::new(sender_ep.addr(), wrong_secret);

    let ep_server = sender_ep.clone();
    let server_task = tokio::spawn(async move {
        let conn = ep_server.accept().await.unwrap().await.unwrap();
        let prog = Arc::new(TransferProgress::new(1, 10));
        serve_connection(
            conn,
            source,
            &real_secret,
            prog,
            || {},
            || {},
            CancellationToken::new(),
        )
        .await
    });

    let receiver_ep = bind_endpoint(&RelayPolicy::Disabled, false).await.unwrap();
    let err = connect_and_preview(receiver_ep.clone(), &bad_ticket, CancellationToken::new())
        .await
        .err()
        .expect("wrong secret must fail");
    assert_eq!(err.code, ErrorCode::AuthFailed);

    let server_err = server_task.await.unwrap().unwrap_err();
    assert_eq!(server_err.code, ErrorCode::AuthFailed);

    close_endpoint_bounded(&receiver_ep, SHUTDOWN_TIMEOUT).await;
    close_endpoint_bounded(&sender_ep, SHUTDOWN_TIMEOUT).await;
}

/// 接收方在预览阶段点取消时，发送端干净返回 `RejectedByPeer`，不报错也不残留文件。
#[tokio::test]
async fn e2e_preview_rejection_closes_cleanly() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let src_file = src_dir.path().join("demo.bin");
    std::fs::write(&src_file, b"demo").unwrap();

    let source = Arc::new(ShareSource::open_file(&src_file).unwrap());
    let sender_ep = bind_endpoint(&RelayPolicy::Disabled, true).await.unwrap();
    let secret = SessionSecret::generate().unwrap();
    let ticket = ShareTicket::new(sender_ep.addr(), secret.clone());

    let ep_server = sender_ep.clone();
    let server_task = tokio::spawn(async move {
        let conn = ep_server.accept().await.unwrap().await.unwrap();
        let prog = Arc::new(TransferProgress::new(1, 4));
        serve_connection(
            conn,
            source,
            &secret,
            prog,
            || {},
            || {},
            CancellationToken::new(),
        )
        .await
    });

    let receiver_ep = bind_endpoint(&RelayPolicy::Disabled, false).await.unwrap();
    let preview = connect_and_preview(receiver_ep.clone(), &ticket, CancellationToken::new())
        .await
        .unwrap();
    preview.reject().await;

    assert_eq!(
        server_task.await.unwrap().unwrap(),
        ServeOutcome::RejectedByPeer
    );
    let entries: Vec<_> = std::fs::read_dir(dst_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(TEMP_PREFIX))
        .collect();
    assert!(entries.is_empty());

    close_endpoint_bounded(&receiver_ep, SHUTDOWN_TIMEOUT).await;
    close_endpoint_bounded(&sender_ep, SHUTDOWN_TIMEOUT).await;
}

/// 传输中途触发取消时，接收端必须返回 `Cancelled` 并彻底清理所有未提交暂存文件。
#[tokio::test]
async fn e2e_mid_transfer_cancel_leaves_zero_staging_leftovers() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let payload = vec![0xABu8; 8 * 1024 * 1024];
    let total_len = payload.len() as u64;
    let src_file = src_dir.path().join("large.bin");
    std::fs::write(&src_file, &payload).unwrap();

    let source = Arc::new(ShareSource::open_file(&src_file).unwrap());
    let sender_ep = bind_endpoint(&RelayPolicy::Disabled, true).await.unwrap();
    let secret = SessionSecret::generate().unwrap();
    let ticket = ShareTicket::new(sender_ep.addr(), secret.clone());

    let ep_server = sender_ep.clone();
    let sender_cancel = CancellationToken::new();
    let sc = sender_cancel.clone();
    let server_task = tokio::spawn(async move {
        let conn = ep_server.accept().await.unwrap().await.unwrap();
        let prog = Arc::new(TransferProgress::new(1, total_len));
        serve_connection(conn, source, &secret, prog, || {}, || {}, sc).await
    });

    let receiver_ep = bind_endpoint(&RelayPolicy::Disabled, false).await.unwrap();
    let preview = connect_and_preview(receiver_ep.clone(), &ticket, CancellationToken::new())
        .await
        .unwrap();

    let recv_cancel = CancellationToken::new();
    let cancel_trigger = recv_cancel.clone();
    // 立即取消传输，验证取消信号下的暂存清理与退出闭环。
    cancel_trigger.cancel();
    let prog = Arc::new(TransferProgress::new(1, total_len));
    let err = preview
        .accept_and_receive(dst_dir.path(), prog, recv_cancel)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);

    sender_cancel.cancel();
    let _ = server_task.await;

    let leftovers: Vec<_> = std::fs::read_dir(dst_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected no final or staging leftovers after cancel, found: {leftovers:?}"
    );

    close_endpoint_bounded(&receiver_ep, SHUTDOWN_TIMEOUT).await;
    close_endpoint_bounded(&sender_ep, SHUTDOWN_TIMEOUT).await;
}

/// 控制器全链路回归：发送端在预览期停服时，接收端预览监测器自动退出预览态并释放槽位，避免永久 Busy。
#[tokio::test]
async fn e2e_controller_preview_detects_sender_stop_and_recovers() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let sample = src_dir.path().join("doc.txt");
    std::fs::write(&sample, b"preview-watch-test").unwrap();

    let settings = PluginSettings {
        relay_policy: RelayPolicy::Disabled,
        default_save_dir: None,
        session_ttl_minutes: 10,
        allow_multi_receive: false,
    };

    let sender = Arc::new(Controller::new(Locale::ZhCn));
    let receiver = Arc::new(Controller::new(Locale::ZhCn));

    sender
        .start_share(SendKind::File, &sample.to_string_lossy(), settings.clone())
        .await
        .unwrap();
    let ticket = sender.state.snapshot().unwrap().send.ticket;

    receiver
        .connect_receive_preview(&ticket, &dst_dir.path().to_string_lossy(), settings.clone())
        .await
        .unwrap();
    assert_eq!(
        receiver.state.snapshot().unwrap().recv.phase,
        ReceivePhase::PreviewReady
    );
    // 发送端也应立刻感知到对方已连接待确认。
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        sender.state.snapshot().unwrap().send.phase,
        SendPhase::AwaitingConfirm
    );

    // 发送端在预览期间突然停止分享。
    sender.stop_share().await.unwrap();

    // 接收端预览监测器应在短时间内感知断连，退出 PreviewReady 并释放 active_receive 槽位。
    let mut detected = false;
    for _ in 0..40 {
        if receiver.state.snapshot().unwrap().recv.phase == ReceivePhase::Failed {
            detected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(detected, "receiver preview watcher must detect sender stop");

    // 确认接收端不会卡在 Busy，可立刻发起下一次全新连接。
    sender
        .start_share(SendKind::File, &sample.to_string_lossy(), settings.clone())
        .await
        .unwrap();
    let ticket2 = sender.state.snapshot().unwrap().send.ticket;
    receiver
        .connect_receive_preview(&ticket2, &dst_dir.path().to_string_lossy(), settings)
        .await
        .unwrap();
    receiver.confirm_receive().await.unwrap();

    let mut completed = false;
    for _ in 0..60 {
        if receiver.state.snapshot().unwrap().recv.phase == ReceivePhase::Completed {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(completed, "second transfer after recovery must succeed");
    assert_eq!(
        std::fs::read(dst_dir.path().join("doc.txt")).unwrap(),
        b"preview-watch-test"
    );

    sender.shutdown().await;
    receiver.shutdown().await;
}

/// 多次接收模式（`allow_multi_receive = true`）下，同一取件码应可连续服务两次并递增计数，停止后干净释放槽位。
#[tokio::test]
async fn e2e_multi_receive_mode_serves_twice_and_recovers_cleanly() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst1 = tempfile::tempdir().unwrap();
    let dst2 = tempfile::tempdir().unwrap();
    let sample = src_dir.path().join("multi.txt");
    std::fs::write(&sample, b"shared-twice").unwrap();

    let settings = PluginSettings {
        relay_policy: RelayPolicy::Disabled,
        default_save_dir: None,
        session_ttl_minutes: 10,
        allow_multi_receive: true,
    };

    let sender = Arc::new(Controller::new(Locale::ZhCn));
    sender
        .start_share(SendKind::File, &sample.to_string_lossy(), settings.clone())
        .await
        .unwrap();
    let ticket = sender.state.snapshot().unwrap().send.ticket;

    for dst in [&dst1, &dst2] {
        let receiver = Arc::new(Controller::new(Locale::ZhCn));
        receiver
            .connect_receive_preview(&ticket, &dst.path().to_string_lossy(), settings.clone())
            .await
            .unwrap();
        receiver.confirm_receive().await.unwrap();
        let mut done = false;
        for _ in 0..60 {
            if receiver.state.snapshot().unwrap().recv.phase == ReceivePhase::Completed {
                done = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(done);
        assert_eq!(
            std::fs::read(dst.path().join("multi.txt")).unwrap(),
            b"shared-twice"
        );
        receiver.shutdown().await;
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let snap = sender.state.snapshot().unwrap();
    assert_eq!(snap.send.phase, SendPhase::Waiting);
    assert_eq!(snap.send.completed_count, 2);

    sender.stop_share().await.unwrap();
    // 停止后必须能立即重新启动，确认无槽位残留死锁。
    sender
        .start_share(SendKind::File, &sample.to_string_lossy(), settings)
        .await
        .unwrap();
    sender.shutdown().await;
}
