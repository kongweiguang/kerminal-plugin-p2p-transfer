//! 插件业务控制器：编排发送分享、接收预览与落盘、超时回收、路径监测与进度推送。
//! @author kongweiguang

use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use iroh::Endpoint;
use tokio::{
    sync::{Mutex, watch},
    task::JoinHandle,
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{MAX_AUTH_FAILURES, PATH_POLL_INTERVAL, PROGRESS_PUSH_INTERVAL, SHUTDOWN_TIMEOUT},
    error::{AppError, AppResult, ErrorCode},
    fs_root::ShareSource,
    l10n::Locale,
    state::{ReceivePhase, SendKind, SendPhase, State},
    ticket::{SessionSecret, ShareTicket},
    transfer::{
        PreviewSession, ServeOutcome, TransferProgress, connect_and_preview, serve_connection,
    },
    transport::{PluginSettings, bind_endpoint, close_endpoint_bounded},
};

struct ActiveShare {
    endpoint: Endpoint,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

struct ActiveReceive {
    endpoint: Endpoint,
    cancel: CancellationToken,
    preview: Option<PreviewSession>,
    task: Option<JoinHandle<()>>,
}

/// 核心控制器：封装所有异步网络与文件任务，保证同一方向状态转换互斥且关闭时完整回收。
pub struct Controller {
    pub state: Arc<State>,
    settings: Mutex<PluginSettings>,
    active_share: Mutex<Option<ActiveShare>>,
    active_receive: Mutex<Option<ActiveReceive>>,
    notify_tx: watch::Sender<u64>,
}

impl Controller {
    /// 创建全新控制器实例。
    pub fn new(locale: Locale) -> Self {
        let (notify_tx, _) = watch::channel(0u64);
        Self {
            state: Arc::new(State::new(locale)),
            settings: Mutex::new(PluginSettings::default()),
            active_share: Mutex::new(None),
            active_receive: Mutex::new(None),
            notify_tx,
        }
    }

    /// 订阅后台进度/路径/生命周期变化通知，供视图层节流广播 `view.update`。
    pub fn subscribe_updates(&self) -> watch::Receiver<u64> {
        self.notify_tx.subscribe()
    }

    /// 通知所有已打开视图有最新运行态变化。
    fn bump_revision(&self) {
        self.notify_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    /// 应用最新读取到的宿主设置。
    pub async fn set_settings(&self, settings: PluginSettings) -> AppResult<()> {
        *self.settings.lock().await = settings.clone();
        self.state.apply_settings(&settings)?;
        Ok(())
    }

    /// 读取当前有效设置副本。
    pub async fn current_settings(&self) -> PluginSettings {
        self.settings.lock().await.clone()
    }

    /// 启动分享：锁定本地文件/目录句柄 -> 绑定临时 Iroh Endpoint -> 生成 `kpt1-...` 取件码 -> 后台接收入站连接。
    pub async fn start_share(
        self: &Arc<Self>,
        kind: SendKind,
        raw_path: &str,
        settings: PluginSettings,
    ) -> AppResult<()> {
        self.set_settings(settings.clone()).await?;

        {
            let guard = self.active_share.lock().await;
            if guard.is_some() {
                return Err(AppError::new(ErrorCode::Busy, "share already running"));
            }
        }

        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err(AppError::new(ErrorCode::InvalidInput, "empty share path"));
        }

        self.state.update(|snap| {
            snap.error = None;
            snap.send.phase = SendPhase::Starting;
            snap.send.kind = kind;
            match kind {
                SendKind::File => snap.send.file_path = trimmed.to_owned(),
                SendKind::Directory => snap.send.dir_path = trimmed.to_owned(),
            }
            snap.send.copied = false;
        })?;
        self.bump_revision();

        // 文件/目录遍历涉及本地磁盘元数据读取，放入阻塞线程池防止阻塞异步运行时。
        let path_buf = PathBuf::from(trimmed);
        let source_res = tokio::task::spawn_blocking(move || match kind {
            SendKind::File => ShareSource::open_file(&path_buf),
            SendKind::Directory => ShareSource::open_directory(&path_buf),
        })
        .await
        .map_err(|err| AppError::new(ErrorCode::Io, err.to_string()))?;

        let source = match source_res {
            Ok(source) => Arc::new(source),
            Err(err) => {
                self.record_send_failure(&err);
                return Err(err);
            }
        };

        let endpoint = match bind_endpoint(&settings.relay_policy, true).await {
            Ok(ep) => ep,
            Err(err) => {
                self.record_send_failure(&err);
                return Err(err);
            }
        };

        let secret = match SessionSecret::generate() {
            Ok(secret) => secret,
            Err(err) => {
                close_endpoint_bounded(&endpoint, SHUTDOWN_TIMEOUT).await;
                self.record_send_failure(&err);
                return Err(err);
            }
        };

        let addr = endpoint.addr();
        let ticket = match ShareTicket::new(addr, secret.clone()).encode() {
            Ok(code) => code,
            Err(err) => {
                close_endpoint_bounded(&endpoint, SHUTDOWN_TIMEOUT).await;
                self.record_send_failure(&err);
                return Err(err);
            }
        };

        let total_files = source.total_files();
        let total_bytes = source.total_bytes();
        let target_name = source.root_name().to_owned();
        let cancel = CancellationToken::new();

        self.state.update(|snap| {
            snap.send.phase = SendPhase::Waiting;
            snap.send.target_name = target_name;
            snap.send.total_files = total_files;
            snap.send.total_bytes = total_bytes;
            snap.send.files_done = 0;
            snap.send.bytes_done = 0;
            snap.send.speed_bps = 0;
            snap.send.current_file.clear();
            snap.send.ticket = ticket;
            snap.send.copied = false;
            snap.error = None;
        })?;
        self.bump_revision();

        let controller = Arc::clone(self);
        let ep_clone = endpoint.clone();
        let task_cancel = cancel.clone();
        let ttl = Duration::from_secs(settings.session_ttl_minutes * 60);
        let allow_multi = settings.allow_multi_receive;

        let task = tokio::spawn(async move {
            controller
                .run_share_loop(ep_clone, source, secret, ttl, allow_multi, task_cancel)
                .await;
        });

        *self.active_share.lock().await = Some(ActiveShare {
            endpoint,
            cancel,
            task,
        });
        Ok(())
    }

    /// 发送端后台监听循环：接受入站连接、限制鉴权失败次数、到期自动停止并安全回收端点。
    async fn run_share_loop(
        self: Arc<Self>,
        endpoint: Endpoint,
        source: Arc<ShareSource>,
        secret: SessionSecret,
        ttl: Duration,
        allow_multi: bool,
        cancel: CancellationToken,
    ) {
        let deadline = tokio::time::Instant::now() + ttl;
        let mut auth_failures = 0u32;

        loop {
            let incoming = tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep_until(deadline) => {
                    let _ = self.state.update(|snap| {
                        snap.send.phase = SendPhase::Idle;
                        snap.send.ticket.clear();
                        snap.error = Some(snap.locale.error_message(ErrorCode::Expired));
                    });
                    self.bump_revision();
                    break;
                }
                accepted = endpoint.accept() => {
                    match accepted {
                        Some(incoming) => incoming,
                        None => break,
                    }
                }
            };

            let conn = match incoming.await {
                Ok(conn) => conn,
                Err(_) => continue,
            };

            let progress = Arc::new(TransferProgress::new(
                source.total_files(),
                source.total_bytes(),
            ));
            let monitor_cancel = cancel.child_token();
            let monitor_task =
                self.spawn_send_progress_monitor(Arc::clone(&progress), monitor_cancel.clone());

            let state_for_start = Arc::clone(&self.state);
            let notify_for_start = self.notify_tx.clone();
            let outcome = serve_connection(
                conn,
                Arc::clone(&source),
                &secret,
                Arc::clone(&progress),
                move || {
                    let _ = state_for_start.update(|snap| {
                        snap.send.phase = SendPhase::Transferring;
                        snap.send.bytes_done = 0;
                        snap.send.files_done = 0;
                        snap.error = None;
                    });
                    notify_for_start.send_modify(|rev| *rev = rev.wrapping_add(1));
                },
                cancel.clone(),
            )
            .await;

            monitor_cancel.cancel();
            let _ = monitor_task.await;

            match outcome {
                Ok(ServeOutcome::Completed) => {
                    let _ = self.state.update(|snap| {
                        snap.send.bytes_done = snap.send.total_bytes;
                        snap.send.files_done = snap.send.total_files;
                        snap.send.completed_count += 1;
                        if allow_multi {
                            snap.send.phase = SendPhase::Waiting;
                        } else {
                            snap.send.phase = SendPhase::Completed;
                            snap.send.ticket.clear();
                        }
                    });
                    self.bump_revision();
                    if !allow_multi {
                        break;
                    }
                }
                Ok(ServeOutcome::RejectedByPeer) => {
                    let _ = self.state.update(|snap| {
                        snap.send.phase = SendPhase::Waiting;
                        snap.send.bytes_done = 0;
                        snap.send.files_done = 0;
                        snap.send.speed_bps = 0;
                        snap.send.current_file.clear();
                    });
                    self.bump_revision();
                }
                Err(err) if err.code == ErrorCode::Cancelled => break,
                Err(err) if err.code == ErrorCode::AuthFailed => {
                    auth_failures += 1;
                    if auth_failures >= MAX_AUTH_FAILURES {
                        let _ = self.state.update(|snap| {
                            snap.send.phase = SendPhase::Failed;
                            snap.send.ticket.clear();
                            snap.error = Some(snap.locale.error_message(ErrorCode::AuthFailed));
                        });
                        self.bump_revision();
                        break;
                    }
                }
                Err(err) => {
                    let _ = self.state.update(|snap| {
                        snap.send.phase = SendPhase::Waiting;
                        snap.send.speed_bps = 0;
                        snap.error = Some(snap.locale.error_message(err.code));
                    });
                    self.bump_revision();
                }
            }
        }

        close_endpoint_bounded(&endpoint, SHUTDOWN_TIMEOUT).await;
        let mut guard = self.active_share.lock().await;
        if guard
            .as_ref()
            .is_some_and(|active| active.cancel.is_cancelled() || !allow_multi)
        {
            *guard = None;
        }
    }

    /// 停止当前分享：撤销取件码、取消后台任务并等待端点优雅关闭。
    pub async fn stop_share(&self) -> AppResult<()> {
        let active = self.active_share.lock().await.take();
        if let Some(active) = active {
            let _ = self.state.update(|snap| {
                snap.send.phase = SendPhase::Stopping;
                snap.send.ticket.clear();
            });
            self.bump_revision();
            active.cancel.cancel();
            close_endpoint_bounded(&active.endpoint, SHUTDOWN_TIMEOUT).await;
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, active.task).await;
        }
        self.state.update(|snap| {
            snap.send.phase = SendPhase::Idle;
            snap.send.ticket.clear();
            snap.send.bytes_done = 0;
            snap.send.files_done = 0;
            snap.send.speed_bps = 0;
            snap.send.current_file.clear();
            snap.send.copied = false;
            snap.error = None;
        })?;
        self.bump_revision();
        Ok(())
    }

    /// 接收阶段 1：解析取件码 -> 拨号对端 -> 拉取清单并进入预览确认态。
    pub async fn connect_receive_preview(
        self: &Arc<Self>,
        raw_ticket: &str,
        raw_save_dir: &str,
        settings: PluginSettings,
    ) -> AppResult<()> {
        self.set_settings(settings.clone()).await?;
        {
            let guard = self.active_receive.lock().await;
            if guard.is_some() {
                return Err(AppError::new(ErrorCode::Busy, "receive already active"));
            }
        }

        let ticket = ShareTicket::decode(raw_ticket)?;
        let save_dir = raw_save_dir.trim();
        if save_dir.is_empty() {
            return Err(AppError::new(ErrorCode::InvalidInput, "empty save dir"));
        }
        // 提前验证保存目录可安全打开，避免连上对端预览后再发现目录无效。
        let dir_check = PathBuf::from(save_dir);
        tokio::task::spawn_blocking(move || crate::fs_root::ReceiveRoot::open(&dir_check))
            .await
            .map_err(|err| AppError::new(ErrorCode::Io, err.to_string()))??;

        self.state.update(|snap| {
            snap.error = None;
            snap.recv.phase = ReceivePhase::Connecting;
            snap.recv.ticket_input = raw_ticket.trim().to_owned();
            snap.recv.save_dir = save_dir.to_owned();
        })?;
        self.bump_revision();

        let endpoint = match bind_endpoint(&settings.relay_policy, false).await {
            Ok(ep) => ep,
            Err(err) => {
                self.record_recv_failure(&err);
                return Err(err);
            }
        };

        let cancel = CancellationToken::new();
        let preview = match connect_and_preview(endpoint.clone(), &ticket, cancel.clone()).await {
            Ok(session) => session,
            Err(err) => {
                close_endpoint_bounded(&endpoint, SHUTDOWN_TIMEOUT).await;
                self.record_recv_failure(&err);
                return Err(err);
            }
        };

        let path_info = preview.path_info();
        let manifest = preview.manifest.clone();

        self.state.update(|snap| {
            snap.recv.phase = ReceivePhase::PreviewReady;
            snap.recv.preview_name = manifest.root_name;
            snap.recv.preview_is_dir = manifest.is_dir;
            snap.recv.total_files = manifest.total_files;
            snap.recv.total_bytes = manifest.total_bytes;
            snap.recv.files_done = 0;
            snap.recv.bytes_done = 0;
            snap.recv.speed_bps = 0;
            snap.recv.current_file.clear();
            snap.recv.saved_name.clear();
            snap.recv.path_info = path_info;
            snap.error = None;
        })?;
        self.bump_revision();

        *self.active_receive.lock().await = Some(ActiveReceive {
            endpoint,
            cancel,
            preview: Some(preview),
            task: None,
        });
        Ok(())
    }

    /// 接收阶段 2：用户确认预览后启动后台流式接收与 BLAKE3 校验落盘。
    pub async fn confirm_receive(self: &Arc<Self>) -> AppResult<()> {
        let (preview, save_dir, cancel, endpoint) = {
            let mut guard = self.active_receive.lock().await;
            let Some(active) = guard.as_mut() else {
                return Err(AppError::new(ErrorCode::InvalidInput, "no active preview"));
            };
            let Some(preview) = active.preview.take() else {
                return Err(AppError::new(ErrorCode::Busy, "receive already running"));
            };
            let save_dir = self.state.snapshot()?.recv.save_dir;
            (
                preview,
                PathBuf::from(save_dir),
                active.cancel.clone(),
                active.endpoint.clone(),
            )
        };

        let total_files = preview.manifest.total_files;
        let total_bytes = preview.manifest.total_bytes;
        let progress = Arc::new(TransferProgress::new(total_files, total_bytes));
        progress.set_path_info(preview.path_info());

        self.state.update(|snap| {
            snap.recv.phase = ReceivePhase::Receiving;
            snap.error = None;
        })?;
        self.bump_revision();

        let controller = Arc::clone(self);
        let task = tokio::spawn(async move {
            let monitor_cancel = cancel.child_token();
            let monitor_task = controller
                .spawn_recv_progress_monitor(Arc::clone(&progress), monitor_cancel.clone());

            let result = preview
                .accept_and_receive(&save_dir, Arc::clone(&progress), cancel.clone())
                .await;

            monitor_cancel.cancel();
            let _ = monitor_task.await;
            close_endpoint_bounded(&endpoint, SHUTDOWN_TIMEOUT).await;

            match result {
                Ok(receipt) => {
                    let _ = controller.state.update(|snap| {
                        snap.recv.phase = ReceivePhase::Completed;
                        snap.recv.bytes_done = receipt.bytes_received;
                        snap.recv.files_done = receipt.files_received;
                        snap.recv.saved_name = receipt.saved_name;
                        snap.recv.speed_bps = 0;
                        snap.recv.current_file.clear();
                        snap.error = None;
                    });
                }
                Err(err) if err.code == ErrorCode::Cancelled => {
                    let _ = controller.state.update(|snap| {
                        snap.recv.phase = ReceivePhase::Idle;
                        snap.recv.speed_bps = 0;
                        snap.recv.current_file.clear();
                    });
                }
                Err(err) => {
                    controller.record_recv_failure(&err);
                }
            }
            controller.bump_revision();
            *controller.active_receive.lock().await = None;
        });

        if let Some(active) = self.active_receive.lock().await.as_mut() {
            active.task = Some(task);
        }
        Ok(())
    }

    /// 取消当前接收（支持在预览态放弃，或在接收途中立即中断并清理暂存文件）。
    pub async fn cancel_receive(&self) -> AppResult<()> {
        let active = self.active_receive.lock().await.take();
        if let Some(active) = active {
            let _ = self.state.update(|snap| {
                snap.recv.phase = ReceivePhase::Cancelling;
            });
            self.bump_revision();
            active.cancel.cancel();
            if let Some(preview) = active.preview {
                preview.reject().await;
            }
            close_endpoint_bounded(&active.endpoint, SHUTDOWN_TIMEOUT).await;
            if let Some(task) = active.task {
                let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, task).await;
            }
        }
        self.state.update(|snap| {
            snap.recv.phase = ReceivePhase::Idle;
            snap.recv.bytes_done = 0;
            snap.recv.files_done = 0;
            snap.recv.speed_bps = 0;
            snap.recv.current_file.clear();
            snap.error = None;
        })?;
        self.bump_revision();
        Ok(())
    }

    /// 完成后一键重置接收页签，准备输入下一个取件码。
    pub async fn reset_receive(&self) -> AppResult<()> {
        self.cancel_receive().await?;
        self.state.update(|snap| {
            snap.recv.ticket_input.clear();
            snap.recv.preview_name.clear();
            snap.recv.saved_name.clear();
            snap.recv.total_files = 0;
            snap.recv.total_bytes = 0;
            snap.error = None;
        })?;
        self.bump_revision();
        Ok(())
    }

    /// Sidecar 退出前统一取消并回收全部发送/接收端点与在途任务。
    pub async fn shutdown(&self) {
        let _ = self.stop_share().await;
        let _ = self.cancel_receive().await;
    }

    fn record_send_failure(&self, err: &AppError) {
        let _ = self.state.update(|snap| {
            snap.send.phase = SendPhase::Failed;
            snap.send.ticket.clear();
            snap.error = Some(snap.locale.error_message(err.code));
        });
        self.bump_revision();
    }

    fn record_recv_failure(&self, err: &AppError) {
        let _ = self.state.update(|snap| {
            snap.recv.phase = ReceivePhase::Failed;
            snap.recv.speed_bps = 0;
            snap.error = Some(snap.locale.error_message(err.code));
        });
        self.bump_revision();
    }

    fn spawn_send_progress_monitor(
        self: &Arc<Self>,
        progress: Arc<TransferProgress>,
        cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let controller = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_bytes = 0u64;
            let mut last_at = Instant::now();
            let interval = PROGRESS_PUSH_INTERVAL.min(PATH_POLL_INTERVAL);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = sleep(interval) => {}
                }
                let now = Instant::now();
                let bytes = progress.bytes_done.load(Ordering::Relaxed);
                let files = progress.files_done.load(Ordering::Relaxed);
                let elapsed = now.duration_since(last_at).as_secs_f64().max(0.05);
                let speed = ((bytes.saturating_sub(last_bytes)) as f64 / elapsed) as u64;
                last_bytes = bytes;
                last_at = now;
                let current_file = progress.current_file();
                let path_info = progress.path_info();
                let _ = controller.state.update(|snap| {
                    snap.send.bytes_done = bytes;
                    snap.send.files_done = files;
                    snap.send.speed_bps = speed;
                    snap.send.current_file = current_file;
                    snap.send.path_info = path_info;
                });
                controller.bump_revision();
            }
        })
    }

    fn spawn_recv_progress_monitor(
        self: &Arc<Self>,
        progress: Arc<TransferProgress>,
        cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let controller = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_bytes = 0u64;
            let mut last_at = Instant::now();
            let interval = PROGRESS_PUSH_INTERVAL.min(PATH_POLL_INTERVAL);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = sleep(interval) => {}
                }
                let now = Instant::now();
                let bytes = progress.bytes_done.load(Ordering::Relaxed);
                let files = progress.files_done.load(Ordering::Relaxed);
                let elapsed = now.duration_since(last_at).as_secs_f64().max(0.05);
                let speed = ((bytes.saturating_sub(last_bytes)) as f64 / elapsed) as u64;
                last_bytes = bytes;
                last_at = now;
                let current_file = progress.current_file();
                let path_info = progress.path_info();
                let _ = controller.state.update(|snap| {
                    snap.recv.bytes_done = bytes;
                    snap.recv.files_done = files;
                    snap.recv.speed_bps = speed;
                    snap.recv.current_file = current_file;
                    snap.recv.path_info = path_info;
                });
                controller.bump_revision();
            }
        })
    }
}
