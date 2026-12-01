//! Kerminal 插件 SDK JSON-RPC 视图桥接：处理打开、动作分发、剪贴板、设置同步与实时推送。
//! @author kongweiguang

use std::sync::{Arc, Once};

use kerminal_plugin_sdk::{Context, Error, Result};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{
    config::VIEW_ID,
    error::{AppError, ErrorCode},
    service::Controller,
    state::{SendKind, project_progress_patch, project_view_data},
    transport::PluginSettings,
};

const ERROR_BUSINESS: i32 = -32010;
const ERROR_CANCELLED: i32 = -32002;
const ERROR_INVALID_PARAMS: i32 = -32602;

/// 视图实例注册表：支持多窗口同时打开面板，并由单一后台监听任务节流广播状态更新。
pub struct ViewRegistry {
    controller: Arc<Controller>,
    instances: Mutex<Vec<String>>,
    context: Mutex<Option<Context>>,
    watcher_started: Once,
}

impl ViewRegistry {
    /// 绑定控制器创建视图注册表。
    pub fn new(controller: Arc<Controller>) -> Self {
        Self {
            controller,
            instances: Mutex::new(Vec::new()),
            context: Mutex::new(None),
            watcher_started: Once::new(),
        }
    }

    /// 响应宿主 `view.open`：登记实例、同步宿主设置与上次草稿并返回完整快照。
    pub async fn open(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let instance = instance_id(&params)?;
        let view = params
            .get("view")
            .and_then(Value::as_str)
            .unwrap_or(VIEW_ID);
        if view != VIEW_ID {
            return Err(Error::new(ERROR_INVALID_PARAMS, "unknown view"));
        }
        if cancel.is_cancelled() {
            return Err(Error::new(ERROR_CANCELLED, "cancelled"));
        }

        *self.context.lock().await = Some(context.clone());
        {
            let mut instances = self.instances.lock().await;
            if !instances.iter().any(|existing| existing == &instance) {
                instances.push(instance.clone());
            }
        }
        self.spawn_update_watcher();

        // 从宿主拉取最新插件设置（失败时保留默认安全配置，不阻断面板打开）。
        if let Ok(settings) = fetch_host_settings(context, cancel.clone()).await {
            let _ = self.controller.set_settings(settings).await;
        }

        if let Some(saved) = params.get("state") {
            let _ = self.controller.state.update(|snap| {
                if let Some(dir) = saved.get("recv_save_dir").and_then(Value::as_str)
                    && !dir.trim().is_empty()
                {
                    snap.recv.save_dir = dir.trim().to_owned();
                }
                if let Some(kind) = saved.get("send_kind").and_then(Value::as_str) {
                    snap.send.kind = SendKind::parse(kind);
                }
            });
        }

        if cancel.is_cancelled() {
            self.instances.lock().await.retain(|id| id != &instance);
            return Err(Error::new(ERROR_CANCELLED, "cancelled"));
        }

        let snap = self.controller.state.snapshot().map_err(map_app_error)?;
        Ok(json!({ "data": project_view_data(&snap) }))
    }

    /// 响应宿主 `view.close`：注销视图实例，但绝不停止后台传输任务。
    pub async fn close(&self, params: Value) -> Result<Value> {
        if let Ok(instance) = instance_id(&params) {
            self.instances.lock().await.retain(|id| id != &instance);
        }
        Ok(json!({}))
    }

    /// 响应宿主 `view.state`：只持久化非敏感草稿字段（保存目录与发送类型），绝不落盘取件码或口令。
    pub async fn state(&self) -> Result<Value> {
        let snap = self.controller.state.snapshot().map_err(map_app_error)?;
        Ok(json!({
            "version": 1,
            "state": {
                "recv_save_dir": snap.recv.save_dir,
                "send_kind": snap.send.kind.as_str(),
            }
        }))
    }

    /// 响应宿主 `view.action`：执行业务动作、广播跨窗口状态并返回增量补丁。
    pub async fn action(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(ERROR_INVALID_PARAMS, "missing action"))?;
        let payload = params.get("data").cloned().unwrap_or(Value::Null);
        let caller = instance_id(&params).ok();
        if cancel.is_cancelled() {
            return Err(Error::new(ERROR_CANCELLED, "cancelled"));
        }
        *self.context.lock().await = Some(context.clone());

        let outcome = self.dispatch(context, action, &payload, cancel).await;
        let snap = self.controller.state.snapshot().map_err(map_app_error)?;
        let patch = project_view_data(&snap);

        self.broadcast_to_others(context, caller.as_deref(), patch.clone())
            .await;

        match outcome {
            Ok(()) => Ok(json!({ "patch": patch })),
            Err(err) => {
                // 动作返回协议错误时，宿主不会自动提交 patch；补推一份 view.update 给调用窗口以展示内联错误。
                if let Some(caller) = caller.as_deref() {
                    let _ = context
                        .notify("view.update", json!({ "instance": caller, "patch": patch }))
                        .await;
                }
                Err(err)
            }
        }
    }

    async fn dispatch(
        self: &Arc<Self>,
        context: &Context,
        action: &str,
        payload: &Value,
        cancel: CancellationToken,
    ) -> Result<()> {
        match action {
            "send-kind-changed" => {
                let kind = payload
                    .get("send_kind")
                    .and_then(Value::as_str)
                    .map(SendKind::parse)
                    .unwrap_or_default();
                self.controller
                    .state
                    .update(|snap| {
                        snap.send.kind = kind;
                        snap.error = None;
                    })
                    .map_err(map_app_error)?;
                Ok(())
            }
            "send-start" => {
                let settings = fetch_host_settings(context, cancel).await?;
                let kind = payload
                    .get("send_kind")
                    .and_then(Value::as_str)
                    .map(SendKind::parse)
                    .unwrap_or(
                        self.controller
                            .state
                            .snapshot()
                            .map_err(map_app_error)?
                            .send
                            .kind,
                    );
                let path = match kind {
                    SendKind::File => payload
                        .get("send_file_path")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    SendKind::Directory => payload
                        .get("send_dir_path")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                };
                self.controller
                    .start_share(kind, path, settings)
                    .await
                    .map_err(|err| self.surface_error(err))
            }
            "send-stop" | "send-reset" => self
                .controller
                .stop_share()
                .await
                .map_err(|err| self.surface_error(err)),
            "send-copy-ticket" => {
                let ticket = self
                    .controller
                    .state
                    .snapshot()
                    .map_err(map_app_error)?
                    .send
                    .ticket;
                if ticket.is_empty() {
                    return Err(self.surface_error(AppError::new(
                        ErrorCode::InvalidInput,
                        "no active ticket",
                    )));
                }
                context
                    .request("clipboard.write", json!({ "text": ticket }), cancel)
                    .await?;
                let _ = self.controller.state.update(|snap| {
                    snap.send.copied = true;
                    snap.error = None;
                });
                Ok(())
            }
            "recv-paste-ticket" => {
                let reply = context.request("clipboard.read", json!({}), cancel).await?;
                let text = reply
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                self.controller
                    .state
                    .update(|snap| {
                        snap.recv.ticket_input = text;
                        snap.error = None;
                    })
                    .map_err(map_app_error)?;
                Ok(())
            }
            "recv-connect" => {
                let settings = fetch_host_settings(context, cancel).await?;
                let ticket = payload
                    .get("recv_ticket")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let save_dir = payload
                    .get("recv_save_dir")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                self.controller
                    .connect_receive_preview(ticket, save_dir, settings)
                    .await
                    .map_err(|err| self.surface_error(err))
            }
            "recv-confirm" => self
                .controller
                .confirm_receive()
                .await
                .map_err(|err| self.surface_error(err)),
            "recv-cancel" => self
                .controller
                .cancel_receive()
                .await
                .map_err(|err| self.surface_error(err)),
            "recv-reset" => self
                .controller
                .reset_receive()
                .await
                .map_err(|err| self.surface_error(err)),
            _ => Err(Error::new(ERROR_INVALID_PARAMS, "unknown action")),
        }
    }

    fn surface_error(&self, err: AppError) -> Error {
        let message = self
            .controller
            .state
            .update(|snap| {
                let text = snap.locale.error_message(err.code);
                snap.error = Some(text.clone());
                text
            })
            .unwrap_or_else(|_| err.detail.clone());
        Error::new(ERROR_BUSINESS, message)
    }

    fn spawn_update_watcher(self: &Arc<Self>) {
        self.watcher_started.call_once(|| {
            let registry = Arc::clone(self);
            let mut rx = registry.controller.subscribe_updates();
            tokio::spawn(async move {
                while rx.changed().await.is_ok() {
                    let Ok(snap) = registry.controller.state.snapshot() else {
                        return;
                    };
                    let patch = project_progress_patch(&snap);
                    let instances = registry.instances.lock().await.clone();
                    let Some(ctx) = registry.context.lock().await.clone() else {
                        continue;
                    };
                    for instance in instances {
                        let _ = ctx
                            .notify(
                                "view.update",
                                json!({ "instance": instance, "patch": patch }),
                            )
                            .await;
                    }
                }
            });
        });
    }

    async fn broadcast_to_others(&self, context: &Context, caller: Option<&str>, patch: Value) {
        let instances = self.instances.lock().await.clone();
        for instance in instances {
            if caller.is_some_and(|id| id == instance) {
                continue;
            }
            let _ = context
                .notify(
                    "view.update",
                    json!({ "instance": instance, "patch": patch }),
                )
                .await;
        }
    }
}

/// 从宿主读取插件设置；若宿主尚无该插件设置文件则回落默认设置。
async fn fetch_host_settings(
    context: &Context,
    cancel: CancellationToken,
) -> Result<PluginSettings> {
    let raw = match context.request("settings.get", json!({}), cancel).await {
        Ok(val) => val,
        Err(_) => return Ok(PluginSettings::default()),
    };
    PluginSettings::from_json(&raw).map_err(map_app_error)
}

fn instance_id(params: &Value) -> Result<String> {
    params
        .get("instance")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| Error::new(ERROR_INVALID_PARAMS, "missing instance"))
}

fn map_app_error(err: AppError) -> Error {
    Error::new(ERROR_BUSINESS, err.detail)
}
