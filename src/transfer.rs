//! 流式点对点文件与目录传输引擎：支持接收前清单预览、流式 BLAKE3 校验与取消原子清理。
//! @author kongweiguang

use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use iroh::{
    Endpoint,
    endpoint::{Connection, RecvStream, SendStream},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{
        AUTH_HANDSHAKE_TIMEOUT, CONNECT_HANDSHAKE_TIMEOUT, PROTOCOL_VERSION, STREAM_CHUNK_BYTES,
        TRANSFER_ALPN,
    },
    error::{AppError, AppResult, ErrorCode},
    fs_root::{ReceiveRoot, ShareSource},
    protocol::{
        ClientMessage, ServerMessage, TransferManifest, WireFileEntry, read_frame, write_frame,
    },
    ticket::{SessionSecret, ShareTicket},
    transport::{ConnectionPathInfo, inspect_connection_path},
};

/// 线程安全的实时传输进度计数器，由数据面零阻塞更新、控制面按节流周期读取。
#[derive(Debug, Default)]
pub struct TransferProgress {
    pub bytes_done: AtomicU64,
    pub total_bytes: AtomicU64,
    pub files_done: AtomicUsize,
    pub total_files: AtomicUsize,
    current_file: Mutex<String>,
    path_info: Mutex<ConnectionPathInfo>,
}

impl TransferProgress {
    /// 初始化传输总额度。
    pub fn new(total_files: usize, total_bytes: u64) -> Self {
        Self {
            bytes_done: AtomicU64::new(0),
            total_bytes: AtomicU64::new(total_bytes),
            files_done: AtomicUsize::new(0),
            total_files: AtomicUsize::new(total_files),
            current_file: Mutex::new(String::new()),
            path_info: Mutex::new(ConnectionPathInfo::default()),
        }
    }

    /// 更新当前正在传输的文件相对路径。
    pub fn set_current_file(&self, name: &str) {
        if let Ok(mut guard) = self.current_file.lock() {
            guard.clear();
            guard.push_str(name);
        }
    }

    /// 读取当前正在传输的文件名。
    pub fn current_file(&self) -> String {
        self.current_file
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// 更新连接路径与 RTT 快照。
    pub fn set_path_info(&self, info: ConnectionPathInfo) {
        if let Ok(mut guard) = self.path_info.lock() {
            *guard = info;
        }
    }

    /// 读取最新连接路径与 RTT 快照。
    pub fn path_info(&self) -> ConnectionPathInfo {
        self.path_info
            .lock()
            .map(|guard| *guard)
            .unwrap_or_default()
    }
}

/// 单个发送会话的结果分类，便于上层区分“对方取消预览”“完成传输”与“鉴权失败”。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServeOutcome {
    Completed,
    RejectedByPeer,
}

/// 接收端成功落盘后的汇总回执。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiveReceipt {
    pub files_received: usize,
    pub bytes_received: u64,
    /// 单文件时为最终落盘文件名，文件夹时为实际创建的顶层目录名（可能含自动防覆盖编号）。
    pub saved_name: String,
}

/// 从已打开的分享源构建线缆清单。
pub fn build_manifest(source: &ShareSource) -> TransferManifest {
    let files = source
        .file_items()
        .into_iter()
        .map(|item| WireFileEntry {
            path: item.rel_path.to_wire(),
            size: item.size,
        })
        .collect();
    TransferManifest {
        version: PROTOCOL_VERSION,
        root_name: source.root_name().to_owned(),
        is_dir: source.is_dir(),
        total_files: source.total_files(),
        total_bytes: source.total_bytes(),
        files,
    }
}

/// 发送最后一条控制帧后刷新流 FIN 并短暂等待对端主动关闭，避免本端提前发送
/// `CONNECTION_CLOSE` 抢跑丢弃最后一帧。
async fn finish_and_await_peer_close(send: &mut SendStream, conn: &Connection) {
    let _ = send.finish();
    let _ = timeout(Duration::from_secs(2), conn.closed()).await;
}

/// 发送端处理单个入站 QUIC 连接：首帧鉴权 -> 通知对端已连接 -> 发清单 -> 等确认 -> 异步流式传文件 + BLAKE3 -> 等落盘确认。
pub async fn serve_connection(
    conn: Connection,
    source: Arc<ShareSource>,
    expected_secret: &SessionSecret,
    progress: Arc<TransferProgress>,
    on_peer_connected: impl FnOnce() + Send,
    on_transfer_started: impl FnOnce() + Send,
    cancel: CancellationToken,
) -> AppResult<ServeOutcome> {
    progress.set_path_info(inspect_connection_path(&conn));
    let (mut send, mut recv) = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::new(ErrorCode::Cancelled, "cancelled")),
        accepted = timeout(AUTH_HANDSHAKE_TIMEOUT, conn.accept_bi()) => {
            accepted
                .map_err(|_| AppError::new(ErrorCode::Timeout, "handshake timed out"))?
                .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?
        }
    };

    let hello: ClientMessage = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::new(ErrorCode::Cancelled, "cancelled")),
        msg = timeout(AUTH_HANDSHAKE_TIMEOUT, read_frame(&mut recv)) => {
            msg.map_err(|_| AppError::new(ErrorCode::Timeout, "auth frame timed out"))??
        }
    };

    let ClientMessage::Hello { version, secret } = hello else {
        let _ = write_frame(&mut send, &ServerMessage::AuthRejected).await;
        finish_and_await_peer_close(&mut send, &conn).await;
        return Err(AppError::new(ErrorCode::ProtocolError, "expected hello"));
    };
    if version != PROTOCOL_VERSION {
        let _ = write_frame(
            &mut send,
            &ServerMessage::Error {
                reason: "unsupported version".into(),
            },
        )
        .await;
        finish_and_await_peer_close(&mut send, &conn).await;
        return Err(AppError::new(
            ErrorCode::ProtocolError,
            "unsupported client protocol version",
        ));
    }
    let provided = match SessionSecret::from_base64(&secret) {
        Ok(secret) => secret,
        Err(_) => {
            let _ = write_frame(&mut send, &ServerMessage::AuthRejected).await;
            finish_and_await_peer_close(&mut send, &conn).await;
            return Err(AppError::new(ErrorCode::AuthFailed, "malformed secret"));
        }
    };
    if !expected_secret.constant_time_eq(&provided) {
        let _ = write_frame(&mut send, &ServerMessage::AuthRejected).await;
        finish_and_await_peer_close(&mut send, &conn).await;
        return Err(AppError::new(ErrorCode::AuthFailed, "secret mismatch"));
    }

    let manifest = build_manifest(&source);
    let items = source.file_items();
    progress.set_path_info(inspect_connection_path(&conn));
    on_peer_connected();
    write_frame(&mut send, &ServerMessage::Manifest(manifest)).await?;

    // 等待接收方在 UI 预览后决定开始接收还是取消；期间持续定期刷新路径状态以实时反映打洞升级。
    let decision: ClientMessage = loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = write_frame(&mut send, &ServerMessage::Cancelled).await;
                finish_and_await_peer_close(&mut send, &conn).await;
                return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
            }
            _ = tokio::time::sleep(crate::config::PATH_POLL_INTERVAL) => {
                progress.set_path_info(inspect_connection_path(&conn));
            }
            msg = read_frame(&mut recv) => break msg?,
        }
    };
    match decision {
        ClientMessage::StartTransfer => {}
        ClientMessage::Reject | ClientMessage::Cancel => {
            conn.close(0u32.into(), b"rejected");
            return Ok(ServeOutcome::RejectedByPeer);
        }
        _ => {
            return Err(AppError::new(
                ErrorCode::ProtocolError,
                "unexpected message while waiting for decision",
            ));
        }
    }

    progress.set_path_info(inspect_connection_path(&conn));
    on_transfer_started();

    let mut buffer = vec![0u8; STREAM_CHUNK_BYTES];
    for (index, item) in items.iter().enumerate() {
        if cancel.is_cancelled() {
            let _ = write_frame(&mut send, &ServerMessage::Cancelled).await;
            finish_and_await_peer_close(&mut send, &conn).await;
            return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
        }
        progress.set_path_info(inspect_connection_path(&conn));
        let wire_path = item.rel_path.to_wire();
        progress.set_current_file(&wire_path);

        let src_for_open = Arc::clone(&source);
        let rel_for_open = item.rel_path.clone();
        let opened = tokio::task::spawn_blocking(move || src_for_open.open_item(&rel_for_open))
            .await
            .map_err(|err| AppError::new(ErrorCode::Io, err.to_string()))??;

        if opened.size != item.size {
            let _ = write_frame(
                &mut send,
                &ServerMessage::Error {
                    reason: "source file changed during transfer".into(),
                },
            )
            .await;
            finish_and_await_peer_close(&mut send, &conn).await;
            return Err(AppError::new(
                ErrorCode::Io,
                "source file size changed while sending",
            ));
        }

        write_frame(
            &mut send,
            &ServerMessage::FileStart {
                index,
                path: wire_path,
                size: opened.size,
            },
        )
        .await?;

        let mut reader = tokio::fs::File::from_std(opened.file);
        let mut hasher = blake3::Hasher::new();
        let mut remaining = opened.size;
        while remaining > 0 {
            if cancel.is_cancelled() {
                let _ = write_frame(&mut send, &ServerMessage::Cancelled).await;
                finish_and_await_peer_close(&mut send, &conn).await;
                return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
            }
            let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
            let read_len = tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = write_frame(&mut send, &ServerMessage::Cancelled).await;
                    finish_and_await_peer_close(&mut send, &conn).await;
                    return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
                }
                res = reader.read(&mut buffer[..want]) => res.map_err(AppError::io)?,
            };
            if read_len == 0 {
                return Err(AppError::new(
                    ErrorCode::Io,
                    "unexpected EOF reading source file",
                ));
            }
            let chunk = &buffer[..read_len];
            hasher.update(chunk);
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = write_frame(&mut send, &ServerMessage::Cancelled).await;
                    finish_and_await_peer_close(&mut send, &conn).await;
                    return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
                }
                written = send.write_all(chunk) => {
                    written.map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;
                }
            }
            remaining -= read_len as u64;
            progress
                .bytes_done
                .fetch_add(read_len as u64, Ordering::Relaxed);
            progress.set_path_info(inspect_connection_path(&conn));
        }

        let hash_hex = hasher.finalize().to_hex().to_string();
        write_frame(
            &mut send,
            &ServerMessage::FileEnd {
                index,
                blake3: hash_hex,
            },
        )
        .await?;
        progress.files_done.fetch_add(1, Ordering::Relaxed);
    }

    write_frame(&mut send, &ServerMessage::TransferComplete).await?;
    let _ = send.finish();

    // 等待对端发回 AckComplete，避免发送端提前 close 连接导致尾部包被截断。
    let ack: ClientMessage = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::new(ErrorCode::Cancelled, "cancelled")),
        msg = timeout(AUTH_HANDSHAKE_TIMEOUT, read_frame(&mut recv)) => {
            msg.map_err(|_| AppError::new(ErrorCode::Timeout, "timed out waiting for peer ack"))??
        }
    };
    match ack {
        ClientMessage::AckComplete => {
            conn.close(0u32.into(), b"done");
            Ok(ServeOutcome::Completed)
        }
        ClientMessage::Cancel => {
            conn.close(0u32.into(), b"cancelled");
            Err(AppError::new(ErrorCode::Cancelled, "cancelled by peer"))
        }
        _ => Err(AppError::new(
            ErrorCode::ProtocolError,
            "unexpected completion acknowledgement",
        )),
    }
}

/// 接收端已握手、等待用户确认预览的活跃会话。
pub struct PreviewSession {
    pub endpoint: Endpoint,
    pub conn: Connection,
    pub manifest: TransferManifest,
    send: SendStream,
    recv: RecvStream,
}

impl PreviewSession {
    /// 读取当前 QUIC 连接的最新路径与 RTT 信息。
    pub fn path_info(&self) -> ConnectionPathInfo {
        inspect_connection_path(&self.conn)
    }

    /// 用户在预览阶段放弃接收：通知对端后等待对端收到并关闭连接，避免 `CONNECTION_CLOSE` 抢跑。
    pub async fn reject(mut self) {
        let _ = write_frame(&mut self.send, &ClientMessage::Reject).await;
        finish_and_await_peer_close(&mut self.send, &self.conn).await;
        self.conn.close(0u32.into(), b"rejected");
    }

    /// 用户确认预览后开始接收：逐文件写入独占暂存、流式校验 BLAKE3 并原子不覆盖提交。
    pub async fn accept_and_receive(
        mut self,
        save_dir: &Path,
        progress: Arc<TransferProgress>,
        cancel: CancellationToken,
    ) -> AppResult<ReceiveReceipt> {
        let expected_entries = self.manifest.validate()?;
        let save_dir_owned = save_dir.to_path_buf();
        let is_dir = self.manifest.is_dir;
        let root_name_owned = self.manifest.root_name.clone();
        let receive_root = Arc::new(
            tokio::task::spawn_blocking(move || {
                let base_root = ReceiveRoot::open(&save_dir_owned)?;
                if is_dir {
                    base_root.prepare_folder(&root_name_owned)
                } else {
                    Ok(base_root)
                }
            })
            .await
            .map_err(|err| AppError::new(ErrorCode::Io, err.to_string()))??,
        );

        write_frame(&mut self.send, &ClientMessage::StartTransfer).await?;

        let mut buffer = vec![0u8; STREAM_CHUNK_BYTES];
        let mut last_single_name = String::new();
        let mut total_received = 0u64;

        for (expected_index, (expected_rel, expected_size)) in expected_entries.iter().enumerate() {
            if cancel.is_cancelled() {
                let _ = write_frame(&mut self.send, &ClientMessage::Cancel).await;
                finish_and_await_peer_close(&mut self.send, &self.conn).await;
                return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
            }
            progress.set_path_info(inspect_connection_path(&self.conn));

            let start_msg: ServerMessage = tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = write_frame(&mut self.send, &ClientMessage::Cancel).await;
                    finish_and_await_peer_close(&mut self.send, &self.conn).await;
                    return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
                }
                msg = read_frame(&mut self.recv) => msg?,
            };
            let (index, path, size) = match start_msg {
                ServerMessage::FileStart { index, path, size } => (index, path, size),
                ServerMessage::Cancelled => {
                    return Err(AppError::new(ErrorCode::Cancelled, "cancelled by sender"));
                }
                ServerMessage::Error { reason } => {
                    return Err(AppError::new(ErrorCode::ProtocolError, reason));
                }
                _ => {
                    return Err(AppError::new(
                        ErrorCode::ProtocolError,
                        "expected file_start frame",
                    ));
                }
            };
            if index != expected_index || path != expected_rel.to_wire() || size != *expected_size {
                return Err(AppError::new(
                    ErrorCode::ProtocolError,
                    "file header does not match manifest",
                ));
            }
            progress.set_current_file(&path);

            let root_for_stage = Arc::clone(&receive_root);
            let rel_for_stage = expected_rel.clone();
            let mut guard =
                tokio::task::spawn_blocking(move || root_for_stage.begin_file(&rel_for_stage))
                    .await
                    .map_err(|err| AppError::new(ErrorCode::Io, err.to_string()))??;
            let mut async_file = guard.take_async_writer()?;

            let mut hasher = blake3::Hasher::new();
            let mut remaining = size;
            while remaining > 0 {
                let want =
                    usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
                let read_len = tokio::select! {
                    _ = cancel.cancelled() => {
                        drop(async_file);
                        let _ = write_frame(&mut self.send, &ClientMessage::Cancel).await;
                        finish_and_await_peer_close(&mut self.send, &self.conn).await;
                        return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
                    }
                    read = self.recv.read(&mut buffer[..want]) => {
                        read.map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?
                            .ok_or_else(|| AppError::new(ErrorCode::NetworkError, "stream ended before file completed"))?
                    }
                };
                let chunk = &buffer[..read_len];
                hasher.update(chunk);
                async_file.write_all(chunk).await.map_err(AppError::io)?;
                remaining -= read_len as u64;
                total_received += read_len as u64;
                progress
                    .bytes_done
                    .fetch_add(read_len as u64, Ordering::Relaxed);
                progress.set_path_info(inspect_connection_path(&self.conn));
            }

            let end_msg: ServerMessage = tokio::select! {
                _ = cancel.cancelled() => {
                    drop(async_file);
                    let _ = write_frame(&mut self.send, &ClientMessage::Cancel).await;
                    finish_and_await_peer_close(&mut self.send, &self.conn).await;
                    return Err(AppError::new(ErrorCode::Cancelled, "cancelled"));
                }
                msg = read_frame(&mut self.recv) => msg?,
            };
            let expected_hash = match end_msg {
                ServerMessage::FileEnd {
                    index: end_idx,
                    blake3,
                } if end_idx == expected_index => blake3,
                ServerMessage::Cancelled => {
                    return Err(AppError::new(ErrorCode::Cancelled, "cancelled by sender"));
                }
                ServerMessage::Error { reason } => {
                    return Err(AppError::new(ErrorCode::ProtocolError, reason));
                }
                _ => {
                    return Err(AppError::new(
                        ErrorCode::ProtocolError,
                        "expected file_end frame",
                    ));
                }
            };
            let actual_hash = hasher.finalize().to_hex().to_string();
            if actual_hash != expected_hash {
                // 先释放异步文件句柄再 Drop guard，确保立即按身份清理损坏暂存文件。
                drop(async_file);
                return Err(AppError::new(
                    ErrorCode::IntegrityMismatch,
                    format!("blake3 mismatch for {path}"),
                ));
            }

            async_file.flush().await.map_err(AppError::io)?;
            let std_file = async_file.into_std().await;
            let desired_name = expected_rel.file_name().to_owned();
            let committed_name =
                tokio::task::spawn_blocking(move || guard.commit_returned(std_file, &desired_name))
                    .await
                    .map_err(|err| AppError::new(ErrorCode::Io, err.to_string()))??;
            if !self.manifest.is_dir {
                last_single_name = committed_name;
            }
            progress.files_done.fetch_add(1, Ordering::Relaxed);
        }

        let complete_msg: ServerMessage = read_frame(&mut self.recv).await?;
        match complete_msg {
            ServerMessage::TransferComplete => {}
            ServerMessage::Cancelled => {
                return Err(AppError::new(ErrorCode::Cancelled, "cancelled by sender"));
            }
            _ => {
                return Err(AppError::new(
                    ErrorCode::ProtocolError,
                    "expected transfer_complete frame",
                ));
            }
        }

        write_frame(&mut self.send, &ClientMessage::AckComplete).await?;
        finish_and_await_peer_close(&mut self.send, &self.conn).await;
        self.conn.close(0u32.into(), b"done");

        let saved_name = receive_root
            .created_folder_name()
            .map(ToOwned::to_owned)
            .unwrap_or(last_single_name);

        Ok(ReceiveReceipt {
            files_received: expected_entries.len(),
            bytes_received: total_received,
            saved_name,
        })
    }
}

/// 接收端阶段 1：通过取件码拨号对端、提交会话口令鉴权并拉取传输清单预览。
pub async fn connect_and_preview(
    endpoint: Endpoint,
    ticket: &ShareTicket,
    cancel: CancellationToken,
) -> AppResult<PreviewSession> {
    let conn = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::new(ErrorCode::Cancelled, "cancelled")),
        connected = timeout(
            CONNECT_HANDSHAKE_TIMEOUT,
            endpoint.connect(ticket.endpoint_addr.clone(), TRANSFER_ALPN),
        ) => {
            connected
                .map_err(|_| AppError::new(ErrorCode::Timeout, "dial timed out"))?
                .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?
        }
    };

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;

    write_frame(
        &mut send,
        &ClientMessage::Hello {
            version: PROTOCOL_VERSION,
            secret: ticket.secret.to_base64(),
        },
    )
    .await?;

    let reply: ServerMessage = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::new(ErrorCode::Cancelled, "cancelled")),
        msg = timeout(AUTH_HANDSHAKE_TIMEOUT, read_frame(&mut recv)) => {
            msg.map_err(|_| AppError::new(ErrorCode::Timeout, "manifest timed out"))??
        }
    };

    let manifest = match reply {
        ServerMessage::Manifest(manifest) => {
            manifest.validate()?;
            manifest
        }
        ServerMessage::AuthRejected => {
            conn.close(1u32.into(), b"auth_rejected");
            return Err(AppError::new(ErrorCode::AuthFailed, "auth rejected"));
        }
        ServerMessage::Cancelled => {
            conn.close(0u32.into(), b"cancelled");
            return Err(AppError::new(ErrorCode::Cancelled, "cancelled by sender"));
        }
        ServerMessage::Error { reason } => {
            conn.close(1u32.into(), b"error");
            return Err(AppError::new(ErrorCode::ProtocolError, reason));
        }
        _ => {
            return Err(AppError::new(
                ErrorCode::ProtocolError,
                "unexpected reply to hello",
            ));
        }
    };

    Ok(PreviewSession {
        endpoint,
        conn,
        manifest,
        send,
        recv,
    })
}
